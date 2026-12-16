"""Significant Data Fiduciary and Audit Readiness (Section 10; Rule 13), DPO dashboard,
audit log API and annual audit evidence export."""
from __future__ import annotations

import io
import json
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from pydantic import BaseModel

from dpdp.config import REQUIRED_NOTICE_LOCALES, settings
from dpdp.core import audit, crypto, db
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem

router = APIRouter(tags=["governance", "audit"])

DPIA_TEMPLATES = {
    "new_purpose": ["purpose_description", "necessity_and_proportionality", "data_categories", "lawful_basis",
                    "retention", "processors", "risks_to_principals", "mitigations"],
    "new_technology": ["technology_description", "novelty", "automated_decisions", "risks_to_principals", "mitigations"],
    "large_scale": ["scale_estimate", "data_categories", "cross_border", "risks_to_principals", "mitigations"],
    "children": ["age_assurance_method", "guardian_verification", "detrimental_effect_assessment",
                 "tracking_and_ads_controls", "risks_to_principals", "mitigations"],
    "sdf_annual": ["processing_overview", "risk_register_review", "algorithmic_due_diligence", "breaches_in_period",
                   "dsar_performance", "audit_findings", "mitigations"],
}


class DpiaIn(BaseModel):
    title: str
    template: Literal["new_purpose", "new_technology", "large_scale", "children", "sdf_annual"]
    purposes: list[str] = []
    answers: dict = {}
    risks: list[dict] = []


@router.post("/v1/dpias", status_code=201)
def create_dpia(body: DpiaIn, caller: Caller = Depends(require("governance:admin"))):
    from dpdp.modules.consent import purpose_by_code
    with db.tx(caller.tenant_id, caller.actor) as cur:
        pids = [purpose_by_code(cur, caller.tenant_id, c)["purpose_id"] for c in body.purposes]
        row = cur.execute("""INSERT INTO governance.dpias (tenant_id, title, template, purpose_ids, answers, risks)
                             VALUES (%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (caller.tenant_id, body.title, body.template, pids, json.dumps(body.answers),
                           json.dumps(body.risks))).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="dpia.create",
                     resource=f"dpia:{row['dpia_id']}")
    return {**row, "questions": DPIA_TEMPLATES[body.template],
            "unanswered": [q for q in DPIA_TEMPLATES[body.template] if q not in body.answers]}


class DpiaDecisionIn(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = ""


@router.post("/v1/dpias/{dpia_id}/decision")
def decide_dpia(dpia_id: uuid.UUID, body: DpiaDecisionIn, caller: Caller = Depends(require("governance:approve"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        d = cur.execute("SELECT * FROM governance.dpias WHERE dpia_id=%s FOR UPDATE", (dpia_id,)).fetchone()
        if not d:
            raise Problem(404, "dpia_not_found")
        unanswered = [q for q in DPIA_TEMPLATES[d["template"]] if q not in d["answers"]]
        if body.decision == "approved" and unanswered:
            raise Problem(422, "dpia_incomplete", unanswered=unanswered)
        high = [r for r in d["risks"] if r.get("likelihood", 0) * r.get("impact", 0) >= 15 and not r.get("mitigation")]
        if body.decision == "approved" and high:
            raise Problem(422, "unmitigated_high_risks", risks=high)
        cur.execute("""UPDATE governance.dpias SET status=%s, approved_by=%s, approved_at=now(), next_review_on=%s
                       WHERE dpia_id=%s""",
                    (body.decision, caller.actor, date.today() + timedelta(days=365) if body.decision == "approved" else None,
                     dpia_id))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action=f"dpia.{body.decision}",
                     resource=f"dpia:{dpia_id}", details={"note": body.note})
    return {"dpia_id": str(dpia_id), "status": body.decision}


class AlgorithmIn(BaseModel):
    name: str
    purposes: list[str] = []
    inputs: list[str]
    owner: str
    assessment: dict | None = None


@router.post("/v1/algorithms", status_code=201)
def register_algorithm(body: AlgorithmIn, caller: Caller = Depends(require("governance:admin"))):
    """Rule 13 due diligence: each algorithm that processes personal data records its assessment."""
    from dpdp.modules.consent import purpose_by_code
    with db.tx(caller.tenant_id, caller.actor) as cur:
        pids = [purpose_by_code(cur, caller.tenant_id, c)["purpose_id"] for c in body.purposes]
        row = cur.execute("""INSERT INTO governance.algorithms (tenant_id, name, purpose_ids, inputs, owner, assessment,
                                                                last_assessed_at)
                             VALUES (%s,%s,%s,%s,%s,%s,%s)
                             ON CONFLICT (tenant_id, name) DO UPDATE SET assessment=EXCLUDED.assessment,
                               last_assessed_at=EXCLUDED.last_assessed_at, inputs=EXCLUDED.inputs RETURNING *""",
                          (caller.tenant_id, body.name, pids, body.inputs, body.owner,
                           json.dumps(body.assessment) if body.assessment else None,
                           datetime.now(timezone.utc) if body.assessment else None)).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="algorithm.register",
                     resource=f"algorithm:{body.name}", details={"assessed": bool(body.assessment)})
    return row


# ============================================================== DPO dashboard
@router.get("/v1/dashboard")
def dashboard(caller: Caller = Depends(require("governance:admin", "audit:read"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        one = lambda q, *p: cur.execute(q, (tid, *p)).fetchone()  # noqa: E731
        dsar = one("""SELECT count(*) FILTER (WHERE closed_at IS NULL) AS open,
                             count(*) FILTER (WHERE closed_at IS NULL AND due_at < now()) AS overdue,
                             count(*) FILTER (WHERE closed_at IS NULL AND due_at < now() + interval '7 days') AS due_7d,
                             count(*) FILTER (WHERE closed_at IS NOT NULL AND closed_at <= due_at) AS closed_in_sla,
                             count(*) FILTER (WHERE closed_at IS NOT NULL) AS closed
                      FROM rights.requests WHERE tenant_id=%s""")
        halts = one("""SELECT count(*) FILTER (WHERE acked_at IS NULL AND due_at < now()) AS overdue,
                              count(*) FILTER (WHERE acked_at IS NULL) AS pending
                       FROM consent.halt_acknowledgments WHERE tenant_id=%s""")
        erasure = one("""SELECT count(*) FILTER (WHERE status='awaiting_notice') AS awaiting_notice,
                                count(*) FILTER (WHERE status='running') AS running,
                                count(*) FILTER (WHERE status='on_hold') AS on_hold
                         FROM lifecycle.erasure_cascades WHERE tenant_id=%s""")
        pending_receipts = one("SELECT count(*) AS n FROM lifecycle.erasure_tasks WHERE tenant_id=%s AND status IN ('sent','failed')")
        breaches = cur.execute("""SELECT reference_no, severity, status, report_due_effective_at,
                                         round(extract(epoch FROM report_due_effective_at - now())/3600, 1) AS hours_remaining
                                  FROM breach.incidents WHERE tenant_id=%s AND status NOT IN ('report_filed','closed')
                                  ORDER BY report_due_effective_at""", (tid,)).fetchall()
        vendors = one("""SELECT count(*) FILTER (WHERE risk_score >= 70) AS high_risk,
                                count(*) FILTER (WHERE status='onboarding') AS without_dpa
                         FROM vendor.processors WHERE tenant_id=%s""")
        notices = cur.execute("""SELECT v.notice_code, v.version, count(DISTINCT i.locale) AS locales
                                 FROM consent.notice_versions v LEFT JOIN consent.notice_items i USING (notice_version_id)
                                 WHERE v.tenant_id=%s AND v.status='published' GROUP BY 1,2""", (tid,)).fetchall()
        consent = one("""SELECT count(*) FILTER (WHERE status='granted') AS granted,
                                count(*) FILTER (WHERE status='withdrawn') AS withdrawn,
                                count(DISTINCT principal_token) AS principals
                         FROM consent.consent_state WHERE tenant_id=%s""")
        dpias = one("""SELECT count(*) FILTER (WHERE status IN ('draft','in_review')) AS open,
                              count(*) FILTER (WHERE status='approved' AND next_review_on < current_date) AS review_due
                       FROM governance.dpias WHERE tenant_id=%s""")
        unassessed = one("SELECT count(*) AS n FROM governance.algorithms WHERE tenant_id=%s AND assessment IS NULL")
    return {"generated_at": datetime.now(timezone.utc), "consent": consent,
            "withdrawal_halts": halts, "dsar": dsar, "erasure": {**erasure, "pending_receipts": pending_receipts["n"]},
            "open_breaches": breaches, "vendors": vendors,
            "notice_locale_coverage": [{**n, "required": len(REQUIRED_NOTICE_LOCALES)} for n in notices],
            "dpias": dpias, "algorithms_unassessed": unassessed["n"]}


# ============================================================== audit log API and export
@router.get("/v1/audit/events")
def audit_events(action: str | None = None, since_seq: int = 0, limit: int = 200,
                 caller: Caller = Depends(require("audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        q = """SELECT seq, occurred_at, actor_type, actor_id, action, resource, outcome, purpose_code, details,
                      encode(row_hash,'hex') AS row_hash FROM audit.events WHERE tenant_id=%s AND seq > %s"""
        params: list = [caller.tenant_id, since_seq]
        if action:
            q += " AND action LIKE %s"
            params.append(action.replace("*", "%"))
        return cur.execute(q + " ORDER BY seq LIMIT %s", (*params, min(limit, 1000))).fetchall()


@router.get("/v1/audit/verify")
def audit_verify(caller: Caller = Depends(require("audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        result = audit.verify_chain(cur, caller.tenant_id)
        cps = cur.execute("""SELECT from_seq, to_seq, encode(merkle_root,'hex') AS merkle_root, key_id, created_at
                             FROM audit.checkpoints WHERE tenant_id=%s ORDER BY to_seq DESC LIMIT 5""",
                          (caller.tenant_id,)).fetchall()
    return {**result, "recent_checkpoints": cps, "public_key_pem": crypto.public_key_pem()}


@router.get("/v1/audit/export")
def audit_export(fmt: Literal["json", "pdf"] = "json", caller: Caller = Depends(require("audit:read"))):
    """Annual independent audit bundle (Rule 13): RoPA, DPIAs, algorithms, consent and DSAR statistics,
    breach register, vendor posture, audit chain verification and checkpoints, signed."""
    from dpdp.modules import registry
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        tenant = cur.execute("SELECT legal_name, is_sdf, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
        bundle = {
            "data_fiduciary": tenant, "generated_at": datetime.now(timezone.utc), "generator": "dpdp-platform",
            "ropa": None,
            "dpias": cur.execute("SELECT title, template, status, approved_by, approved_at, next_review_on FROM governance.dpias WHERE tenant_id=%s", (tid,)).fetchall(),
            "algorithms": cur.execute("SELECT name, owner, last_assessed_at, assessment FROM governance.algorithms WHERE tenant_id=%s", (tid,)).fetchall(),
            "breach_register": cur.execute("""SELECT reference_no, title, severity, nature, aware_at, report_due_at,
                                                     report_due_effective_at, status FROM breach.incidents WHERE tenant_id=%s
                                              ORDER BY aware_at""", (tid,)).fetchall(),
            "dsar_statistics": cur.execute("""SELECT type, count(*) AS total, count(*) FILTER (WHERE closed_at <= due_at) AS within_sla,
                                                     round(avg(extract(epoch FROM coalesce(closed_at, now()) - received_at)/86400)::numeric, 1) AS avg_days
                                              FROM rights.requests WHERE tenant_id=%s GROUP BY type""", (tid,)).fetchall(),
            "consent_statistics": cur.execute("""SELECT p.code, s.status, count(*) FROM consent.consent_state s JOIN consent.purposes p
                                                 USING (purpose_id) WHERE s.tenant_id=%s GROUP BY 1,2 ORDER BY 1,2""", (tid,)).fetchall(),
            "vendors": cur.execute("""SELECT code, legal_name, status, risk_score, processing_locations FROM vendor.processors
                                      WHERE tenant_id=%s""", (tid,)).fetchall(),
            "audit_chain": audit.verify_chain(cur, tid),
            "audit_checkpoints": cur.execute("""SELECT from_seq, to_seq, encode(merkle_root,'hex') AS merkle_root,
                                                       encode(signature,'hex') AS signature, key_id FROM audit.checkpoints
                                                WHERE tenant_id=%s ORDER BY to_seq""", (tid,)).fetchall(),
        }
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="audit.export", resource="audit_bundle",
                     details={"format": fmt})
    bundle["ropa"] = registry.ropa(caller)
    payload = json.loads(crypto.canonical_json(bundle))
    signed = {"bundle": payload, "sha256": crypto.sha256(crypto.canonical_json(payload)).hex(),
              "signature": crypto.sign(crypto.canonical_json(payload)).hex(), "key_id": settings().signing_key_id,
              "public_key_pem": crypto.public_key_pem()}
    if fmt == "json":
        return signed
    return Response(content=_pdf(signed), media_type="application/pdf",
                    headers={"Content-Disposition": "attachment; filename=dpdp-audit-bundle.pdf"})


def _pdf(signed: dict) -> bytes:
    """Minimal dependency-free PDF: a readable text rendering of the bundle plus its hash and signature."""
    lines = [f"DPDP audit evidence bundle - {signed['bundle']['data_fiduciary']['legal_name']}",
             f"Generated: {signed['bundle']['generated_at']}", f"SHA-256: {signed['sha256']}",
             f"Signature (Ed25519, {signed['key_id']}): {signed['signature'][:64]}...", ""]
    for section in ("ropa", "dpias", "breach_register", "dsar_statistics", "consent_statistics", "vendors", "audit_chain"):
        lines.append(f"== {section} ==")
        data = signed["bundle"][section]
        rows = data if isinstance(data, list) else [data]
        for r in rows:
            lines.extend(_wrap(json.dumps(r, ensure_ascii=True), 95))
        lines.append("")
    pages = [lines[i:i + 60] for i in range(0, len(lines), 60)] or [[]]
    objs: list[bytes] = []
    font_id = 3
    page_ids = []
    content_objs = []
    for pg in pages:
        text = "BT /F1 8 Tf 40 800 Td 11 TL " + " ".join(f"({_esc(l)}) '" for l in pg) + " ET"
        content_objs.append(text.encode("latin-1", "replace"))
    n_pages = len(pages)
    # object numbering: 1 catalog, 2 pages, 3 font, then (page, content) pairs
    for i in range(n_pages):
        page_ids.append(4 + 2 * i)
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in page_ids)}] /Count {n_pages} >>".encode())
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    for i, c in enumerate(content_objs):
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 {font_id} 0 R >> >> "
                    f"/Contents {5 + 2 * i} 0 R >>".encode())
        objs.append(b"<< /Length " + str(len(c)).encode() + b" >>\nstream\n" + c + b"\nendstream")
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, o in enumerate(objs, start=1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n".encode() + o + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()


def _wrap(s: str, n: int) -> list[str]:
    return [s[i:i + n] for i in range(0, len(s), n)] or [""]


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
