"""Significant Data Fiduciary and Audit Readiness (Section 10; Rule 13), DPO dashboard,
audit log API and annual audit evidence export."""
from __future__ import annotations

import io
import json
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from pydantic import BaseModel, Field

from dpdp.config import REQUIRED_NOTICE_LOCALES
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
                           datetime.now(UTC) if body.assessment else None)).fetchone()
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
                                  FROM breach.incidents WHERE tenant_id=%s AND NOT is_drill AND status NOT IN ('report_filed','closed')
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
    return {"generated_at": datetime.now(UTC), "consent": consent,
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
def audit_export(fmt: Literal["json", "pdf"] = "json", include_events: bool = False,
                 caller: Caller = Depends(require("audit:read"))):
    """Annual independent audit bundle (Rule 13): RoPA, DPIAs, algorithms, consent and DSAR statistics,
    breach register, vendor posture, audit chain verification and checkpoints, signed.

    With include_events=true (JSON only) the bundle also carries every audit event with its hashes, so a reviewer
    can recompute the hash chain and every checkpoint's Merkle root offline with scripts/verify_audit_export.py."""
    from dpdp.modules import registry
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        tenant = cur.execute("SELECT legal_name, is_sdf, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
        bundle = {
            "data_fiduciary": tenant, "generated_at": datetime.now(UTC), "generator": "dpdp-platform",
            "ropa": None,
            "dpias": cur.execute("SELECT title, template, status, approved_by, approved_at, next_review_on FROM governance.dpias WHERE tenant_id=%s", (tid,)).fetchall(),
            "algorithms": cur.execute("SELECT name, owner, last_assessed_at, assessment FROM governance.algorithms WHERE tenant_id=%s", (tid,)).fetchall(),
            "breach_register": cur.execute("""SELECT reference_no, title, severity, nature, aware_at, report_due_at,
                                                     report_due_effective_at, status, is_drill FROM breach.incidents WHERE tenant_id=%s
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
        if include_events and fmt == "json":
            bundle["audit_events"] = audit.export_events(cur, tid)
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="audit.export", resource="audit_bundle",
                     details={"format": fmt, "include_events": include_events})
    bundle["ropa"] = registry.ropa(caller)
    payload = json.loads(crypto.canonical_json(bundle))
    signed = {"bundle": payload, "sha256": crypto.sha256(crypto.canonical_json(payload)).hex(),
              "signature": crypto.sign(crypto.canonical_json(payload)).hex(), "key_id": crypto.key_id(),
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
        text = "BT /F1 8 Tf 40 800 Td 11 TL " + " ".join(f"({_esc(line)}) '" for line in pg) + " ET"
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


# ============================================================== algorithm fairness tests (Rule 13(3))
class GroupCounts(BaseModel):
    """Aggregated outcomes for one group. Send counts, never individual records: scripts/fairness_check.py builds
    them from a CSV on your side."""
    n: int = Field(ge=0)
    predicted_positive: int = Field(ge=0)
    actual_positive: int | None = Field(None, ge=0)
    true_positive: int | None = Field(None, ge=0)
    false_positive: int | None = Field(None, ge=0)


class FairnessIn(BaseModel):
    dataset_ref: str = Field(min_length=3, description="Where the evaluation data came from, e.g. 'loans-holdout-2027Q1'")
    protected_attribute: str = Field(description="e.g. gender, age_band, state, language")
    groups: dict[str, GroupCounts] = Field(min_length=2)
    disparate_impact_min: float = 0.8
    parity_difference_max: float = 0.1
    equal_opportunity_difference_max: float = 0.1
    min_group_size: int = 30


def fairness_metrics(body: FairnessIn) -> tuple[dict, bool]:
    per: dict = {}
    for g, c in body.groups.items():
        if c.predicted_positive > c.n or (c.actual_positive or 0) > c.n:
            raise Problem(422, "bad_counts", f"group {g}: counts exceed n")
        if c.true_positive is not None and c.actual_positive is not None and c.true_positive > c.actual_positive:
            raise Problem(422, "bad_counts", f"group {g}: true_positive exceeds actual_positive")
        m = {"n": c.n, "selection_rate": round(c.predicted_positive / c.n, 4) if c.n else None}
        if c.actual_positive is not None and c.true_positive is not None:
            m["true_positive_rate"] = round(c.true_positive / c.actual_positive, 4) if c.actual_positive else None
        if c.actual_positive is not None and c.false_positive is not None:
            negatives = c.n - c.actual_positive
            m["false_positive_rate"] = round(c.false_positive / negatives, 4) if negatives else None
        per[g] = m
    rates = [m["selection_rate"] for m in per.values() if m["selection_rate"] is not None]
    summary: dict = {}
    checks: dict = {}
    if rates:
        hi, lo = max(rates), min(rates)
        summary["demographic_parity_difference"] = round(hi - lo, 4)
        summary["disparate_impact_ratio"] = round(lo / hi, 4) if hi else 1.0
        checks["disparate_impact"] = summary["disparate_impact_ratio"] >= body.disparate_impact_min
        checks["demographic_parity"] = summary["demographic_parity_difference"] <= body.parity_difference_max
    tprs = [m["true_positive_rate"] for m in per.values() if m.get("true_positive_rate") is not None]
    if len(tprs) >= 2:
        summary["equal_opportunity_difference"] = round(max(tprs) - min(tprs), 4)
        checks["equal_opportunity"] = summary["equal_opportunity_difference"] <= body.equal_opportunity_difference_max
    fprs = [m["false_positive_rate"] for m in per.values() if m.get("false_positive_rate") is not None]
    if len(fprs) >= 2:
        summary["false_positive_rate_difference"] = round(max(fprs) - min(fprs), 4)
        checks["equalised_odds_fpr"] = summary["false_positive_rate_difference"] <= body.equal_opportunity_difference_max
    small = [g for g, m in per.items() if m["n"] < body.min_group_size]
    summary["groups_below_min_size"] = small
    checks["sample_size"] = not small
    return {"groups": per, "summary": summary, "checks": checks}, all(checks.values())


def _algorithm(cur, tid, name: str) -> dict:
    a = cur.execute("SELECT * FROM governance.algorithms WHERE tenant_id=%s AND name=%s", (tid, name)).fetchone()
    if not a:
        raise Problem(404, "algorithm_not_found")
    return a


@router.get("/v1/algorithms")
def list_algorithms(caller: Caller = Depends(require("governance:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT a.algorithm_id, a.name, a.owner, a.inputs, a.last_assessed_at, a.assessment,
                                     (SELECT jsonb_build_object('run_at', f.run_at, 'passed', f.passed,
                                                                'protected_attribute', f.protected_attribute)
                                        FROM governance.fairness_tests f WHERE f.algorithm_id = a.algorithm_id
                                       ORDER BY f.run_at DESC LIMIT 1) AS last_fairness_test
                                FROM governance.algorithms a ORDER BY a.name""").fetchall()


@router.post("/v1/algorithms/{name}/fairness-tests", status_code=201)
def run_fairness_test(name: str, body: FairnessIn, caller: Caller = Depends(require("governance:admin"))):
    """Record a bias test of an algorithm's outcomes across groups (four-fifths rule, parity and equal opportunity).
    The result is hashed, stored append-only and attached to the algorithm's assessment."""
    metrics, passed = fairness_metrics(body)
    thresholds = {"disparate_impact_min": body.disparate_impact_min, "parity_difference_max": body.parity_difference_max,
                  "equal_opportunity_difference_max": body.equal_opportunity_difference_max,
                  "min_group_size": body.min_group_size}
    with db.tx(caller.tenant_id, caller.actor) as cur:
        a = _algorithm(cur, caller.tenant_id, name)
        result = {"algorithm": name, "dataset_ref": body.dataset_ref, "protected_attribute": body.protected_attribute,
                  "metrics": metrics, "thresholds": thresholds, "passed": passed}
        h = crypto.sha256(crypto.canonical_json(result))
        row = cur.execute("""INSERT INTO governance.fairness_tests (tenant_id, algorithm_id, dataset_ref, protected_attribute,
                                    sample_size, metrics, thresholds, passed, result_hash, run_by)
                             VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING test_id, run_at""",
                          (caller.tenant_id, a["algorithm_id"], body.dataset_ref, body.protected_attribute,
                           sum(g.n for g in body.groups.values()), json.dumps(metrics), json.dumps(thresholds), passed,
                           h, caller.actor)).fetchone()
        assessment = dict(a["assessment"] or {})
        assessment.setdefault("fairness", {})[body.protected_attribute] = {
            "passed": passed, "test_id": str(row["test_id"]), "summary": metrics["summary"]}
        cur.execute("UPDATE governance.algorithms SET assessment=%s, last_assessed_at=now() WHERE algorithm_id=%s",
                    (json.dumps(assessment), a["algorithm_id"]))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="algorithm.fairness_test",
                     resource=f"algorithm:{name}", outcome="success" if passed else "error",
                     details={"test_id": str(row["test_id"]), "attribute": body.protected_attribute, "passed": passed,
                              "result_sha256": h.hex()})
    return {"test_id": row["test_id"], "run_at": row["run_at"], **result, "result_sha256": h.hex()}


@router.get("/v1/algorithms/{name}/fairness-tests")
def list_fairness_tests(name: str, caller: Caller = Depends(require("governance:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        a = _algorithm(cur, caller.tenant_id, name)
        return cur.execute("""SELECT test_id, run_at, run_by, dataset_ref, protected_attribute, sample_size, metrics,
                                     thresholds, passed, encode(result_hash,'hex') AS result_sha256
                                FROM governance.fairness_tests WHERE algorithm_id=%s ORDER BY run_at DESC""",
                           (a["algorithm_id"],)).fetchall()


# ============================================================== annual SDF audit cycle (Section 10(2); Rule 13)
SDF_REMINDER_DAYS = (60, 30, 7, 0)


def _cycle_stats(cur, tid, start: date, end: date) -> dict:
    period = (start, end + timedelta(days=1))
    breaches = cur.execute("""SELECT count(*) AS total, count(*) FILTER (WHERE severity IN ('high','critical')) AS high,
                                     count(*) FILTER (WHERE status IN ('report_filed','closed')) AS reported
                                FROM breach.incidents WHERE tenant_id=%s AND NOT is_drill
                                 AND aware_at >= %s AND aware_at < %s""", (tid, *period)).fetchone()
    dsar = cur.execute("""SELECT count(*) AS total, count(*) FILTER (WHERE closed_at <= due_at) AS within_sla
                            FROM rights.requests WHERE tenant_id=%s AND received_at >= %s AND received_at < %s""",
                       (tid, *period)).fetchone()
    algos = cur.execute("""SELECT count(*) AS total,
                                  count(*) FILTER (WHERE EXISTS (SELECT 1 FROM governance.fairness_tests f
                                      WHERE f.algorithm_id = a.algorithm_id AND f.run_at >= %s AND f.run_at < %s)) AS tested,
                                  count(*) FILTER (WHERE EXISTS (SELECT 1 FROM governance.fairness_tests f
                                      WHERE f.algorithm_id = a.algorithm_id AND f.run_at >= %s AND f.run_at < %s
                                        AND NOT f.passed)) AS with_failures
                             FROM governance.algorithms a WHERE a.tenant_id=%s""", (*period, *period, tid)).fetchone()
    return {"breaches": breaches, "dsar": dsar, "algorithms": algos}


def open_cycle(cur, tid, period_start: date, auditor: str | None, actor: str) -> dict:
    period_end = date(period_start.year + 1, period_start.month, period_start.day) - timedelta(days=1) \
        if not (period_start.month == 2 and period_start.day == 29) else date(period_start.year + 1, 2, 28)
    due = period_end + timedelta(days=60)
    row = cur.execute("""INSERT INTO governance.sdf_audit_cycles (tenant_id, period_start, period_end, due_on, auditor)
                         VALUES (%s,%s,%s,%s,%s) ON CONFLICT (tenant_id, period_start) DO NOTHING RETURNING *""",
                      (tid, period_start, period_end, due, auditor)).fetchone()
    if row is None:
        raise Problem(409, "cycle_exists", f"a cycle starting {period_start} already exists")
    for d in SDF_REMINDER_DAYS:
        at = datetime.combine(due - timedelta(days=d), datetime.min.time(), tzinfo=UTC) + timedelta(hours=3, minutes=30)
        if at > datetime.now(UTC):
            from dpdp.core import events
            events.schedule(cur, tid, "sdf.audit", row["cycle_id"], at, {"days_left": d})
    audit.record(cur, tid, actor_type="system" if actor == "worker" else "user", actor_id=actor,
                 action="sdf.cycle.open", resource=f"sdf_cycle:{row['cycle_id']}",
                 details={"period_start": period_start, "due_on": due})
    return row


class CycleIn(BaseModel):
    period_start: date
    auditor: str | None = Field(None, description="Independent data auditor (Section 10(2)(b))")


@router.post("/v1/sdf/audit-cycles", status_code=201)
def create_cycle(body: CycleIn, caller: Caller = Depends(require("governance:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        t = cur.execute("SELECT is_sdf FROM core.tenants WHERE tenant_id=%s", (caller.tenant_id,)).fetchone()
        if not t["is_sdf"]:
            raise Problem(409, "not_sdf", "annual DPIA and audit cycles apply to Significant Data Fiduciaries")
        return open_cycle(cur, caller.tenant_id, body.period_start, body.auditor, caller.actor)


@router.get("/v1/sdf/audit-cycles")
def list_cycles(caller: Caller = Depends(require("governance:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("SELECT * FROM governance.sdf_audit_cycles ORDER BY period_start DESC").fetchall()


def _cycle(cur, cycle_id) -> dict:
    c = cur.execute("SELECT * FROM governance.sdf_audit_cycles WHERE cycle_id=%s FOR UPDATE", (cycle_id,)).fetchone()
    if not c:
        raise Problem(404, "cycle_not_found")
    return c


@router.post("/v1/sdf/audit-cycles/{cycle_id}/prepare")
def prepare_cycle(cycle_id: uuid.UUID, caller: Caller = Depends(require("governance:admin"))):
    """Draft the annual DPIA with the period's facts filled in, and seal the evidence bundle (hash and signature)."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        c = _cycle(cur, cycle_id)
        if c["status"] == "completed":
            raise Problem(409, "cycle_completed")
        stats = json.loads(crypto.canonical_json(_cycle_stats(cur, tid, c["period_start"], c["period_end"])))
        if not c["dpia_id"]:
            answers = {"breaches_in_period": stats["breaches"], "dsar_performance": stats["dsar"],
                       "algorithmic_due_diligence": stats["algorithms"]}
            d = cur.execute("""INSERT INTO governance.dpias (tenant_id, title, template, answers)
                               VALUES (%s,%s,'sdf_annual',%s) RETURNING dpia_id""",
                            (tid, f"Annual DPIA {c['period_start']} to {c['period_end']}", json.dumps(answers))).fetchone()
            cur.execute("UPDATE governance.sdf_audit_cycles SET dpia_id=%s WHERE cycle_id=%s", (d["dpia_id"], cycle_id))
            c["dpia_id"] = d["dpia_id"]
    export = audit_export(fmt="json", include_events=False, caller=caller)
    with db.tx(tid, caller.actor) as cur:
        cur.execute("""UPDATE governance.sdf_audit_cycles SET status='evidence_ready', export_sha256=%s, export_signature=%s
                       WHERE cycle_id=%s""", (export["sha256"], export["signature"], cycle_id))
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="sdf.cycle.evidence",
                     resource=f"sdf_cycle:{cycle_id}", details={"export_sha256": export["sha256"]})
        dpia = cur.execute("SELECT dpia_id, status, answers FROM governance.dpias WHERE dpia_id=%s", (c["dpia_id"],)).fetchone()
    return {"cycle_id": cycle_id, "status": "evidence_ready", "statistics": stats, "dpia": {
        **dpia, "unanswered": [q for q in DPIA_TEMPLATES["sdf_annual"] if q not in dpia["answers"]]},
        "evidence": {"sha256": export["sha256"], "signature": export["signature"], "key_id": export["key_id"],
                     "download": "/v1/audit/export?include_events=true"}}


class CycleCompleteIn(BaseModel):
    auditor: str = Field(min_length=3)
    findings: list[dict] = []
    report_ref: str = Field(min_length=3, description="Reference of the auditor's signed report")


@router.post("/v1/sdf/audit-cycles/{cycle_id}/complete")
def complete_cycle(cycle_id: uuid.UUID, body: CycleCompleteIn, caller: Caller = Depends(require("governance:approve"))):
    """Close the cycle once the evidence is sealed and the annual DPIA is approved; opens the next cycle."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        c = _cycle(cur, cycle_id)
        if c["status"] not in ("evidence_ready", "auditor_review"):
            raise Problem(409, "evidence_not_ready", "run /prepare first")
        dpia = cur.execute("SELECT status FROM governance.dpias WHERE dpia_id=%s", (c["dpia_id"],)).fetchone()
        if not dpia or dpia["status"] != "approved":
            raise Problem(409, "dpia_not_approved", "approve the annual DPIA first")
        cur.execute("""UPDATE governance.sdf_audit_cycles SET status='completed', auditor=%s, findings=%s, completed_at=now()
                       WHERE cycle_id=%s""", (body.auditor, json.dumps([*body.findings, {"report_ref": body.report_ref}]),
                                              cycle_id))
        from dpdp.core import events
        events.cancel(cur, tid, "sdf.audit", cycle_id)
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="sdf.cycle.complete",
                     resource=f"sdf_cycle:{cycle_id}", details={"auditor": body.auditor, "report_ref": body.report_ref,
                                                                "findings": len(body.findings)})
        nxt = cur.execute("SELECT 1 FROM governance.sdf_audit_cycles WHERE tenant_id=%s AND period_start=%s",
                          (tid, c["period_end"] + timedelta(days=1))).fetchone()
        next_cycle = None if nxt else open_cycle(cur, tid, c["period_end"] + timedelta(days=1), body.auditor, caller.actor)
    return {"cycle_id": cycle_id, "status": "completed", "next_cycle": next_cycle}


def ensure_sdf_cycle(cur, tid, today: date) -> dict | None:
    """Worker: an SDF tenant always has a cycle covering today."""
    t = cur.execute("SELECT is_sdf FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
    if not t or not t["is_sdf"]:
        return None
    if cur.execute("""SELECT 1 FROM governance.sdf_audit_cycles WHERE tenant_id=%s
                      AND period_start <= %s AND period_end >= %s""", (tid, today, today)).fetchone():
        return None
    last = cur.execute("SELECT max(period_end) AS e FROM governance.sdf_audit_cycles WHERE tenant_id=%s", (tid,)).fetchone()["e"]
    start = last + timedelta(days=1) if last and last + timedelta(days=1) <= today else today.replace(day=1)
    return open_cycle(cur, tid, start, None, "worker")


def fire_sdf_reminder(cur, tid, cycle_id, days_left: int) -> None:
    c = cur.execute("SELECT status, due_on FROM governance.sdf_audit_cycles WHERE cycle_id=%s", (cycle_id,)).fetchone()
    if not c or c["status"] == "completed":
        return
    from dpdp.core import events
    events.emit(cur, tid, "governance.v1", "sdf.audit.due", str(cycle_id), {"days_left": days_left, "due_on": c["due_on"]})
    audit.record(cur, tid, actor_type="system", actor_id="sdf-clock", action="sdf.cycle.reminder",
                 resource=f"sdf_cycle:{cycle_id}", outcome="error" if days_left == 0 else "success",
                 details={"days_left": days_left})
