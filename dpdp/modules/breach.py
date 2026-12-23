"""Personal Data Breach Intimation Engine (Section 8(6); Rule 7).

* Intake with separate `detected_at` and `aware_at` (the clock starts at awareness).
* Triage sets a severity for prioritisation only: every personal data breach is intimated.
* Drafts for (a) each affected principal and the Board without delay, and (b) the detailed Board
  report within 72 hours, with completeness checks against the Rule 7 contents.
* Extension requests move the deadline only when a grant is recorded.
* A signed evidence pack for the Board or an auditor.
"""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp import regimes
from dpdp.config import settings
from dpdp.core import audit, crypto, db, events, notify
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import identity

router = APIRouter(prefix="/v1/breaches", tags=["breach"])

SENSITIVE = {"financial", "health", "biometric", "child", "government_id", "credentials", "location"}

# Fields Rule 7 expects in each intimation. Missing fields block approval.
REQUIRED_FIELDS = {
    "principals": ["description", "when", "consequences", "mitigation", "safety_steps", "contact"],
    "board_initial": ["description", "nature", "extent", "timing", "location", "likely_impact"],
    "board_supplement": ["description", "update"],
    "board_detailed": ["facts", "circumstances", "reasons", "mitigation_measures", "findings_on_person_responsible",
                       "remedial_measures", "principal_intimation_report"],
}


def triage(nature: str, categories: list[str], affected: int | None, children: bool, encrypted: bool | None) -> str:
    score = 0
    score += 3 if SENSITIVE & set(categories) else 1
    score += 3 if (affected or 0) >= 100_000 else 2 if (affected or 0) >= 1_000 else 1
    score += 3 if children else 0
    score += 0 if encrypted else 2
    score += 2 if nature in ("unauthorised_disclosure", "unauthorised_access") else 1
    return "critical" if score >= 10 else "high" if score >= 7 else "medium" if score >= 5 else "low"


class IncidentIn(BaseModel):
    title: str
    detected_at: datetime
    aware_at: datetime
    occurred_from: datetime | None = None
    occurred_to: datetime | None = None
    nature: Literal["unauthorised_access", "unauthorised_disclosure", "loss", "alteration", "destruction",
                    "unavailability"]
    data_categories: list[str]
    affected_principals_est: int | None = None
    involves_children: bool = False
    data_encrypted: bool | None = None
    processor_code: str | None = None
    locations: list[str] = []
    description: str = ""
    severity: Literal["low", "medium", "high", "critical"] | None = None
    cyber_category: str | None = Field(None, description="CERT-In Annexure I incident type (see GET /v1/regimes/cert_in)")
    protected_systems: list[str] = Field([], description="codes of protected systems (IT Act s.70) the incident touches")
    is_drill: bool = Field(False, description="Tabletop / go-live drill: runs the full workflow, but no principal "
                                               "notices are queued and no webhooks are sent")


def _timeline(cur: Cursor, tid, incident_id, actor: str, entry: str, evidence_ref: str | None = None) -> None:
    cur.execute("INSERT INTO breach.timeline (tenant_id, incident_id, actor, entry, evidence_ref) VALUES (%s,%s,%s,%s,%s)",
                (tid, incident_id, actor, entry, evidence_ref))


def _schedule_reminders(cur: Cursor, tid, incident_id, due: datetime) -> None:
    cur.execute("UPDATE core.timers SET status='cancelled' WHERE kind='breach.reminder' AND ref_id=%s AND status='scheduled'",
                (incident_id,))
    now = datetime.now(UTC)
    for hrs_before in (48, 24, 6, 0):
        at = due - timedelta(hours=hrs_before)
        if at > now:
            events.schedule(cur, tid, "breach.reminder", incident_id, at, {"hours_left": hrs_before})
        elif hrs_before == 0:  # reported after the deadline: raise "deadline reached" on the worker's next pass
            events.schedule(cur, tid, "breach.reminder", incident_id, now, {"hours_left": 0})


@router.post("", status_code=201)
def report_incident(body: IncidentIn, caller: Caller = Depends(require("breach:admin", "breach:report"))):
    if body.aware_at < body.detected_at - timedelta(days=3650):
        raise Problem(422, "bad_dates")
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        processor_id = None
        if body.processor_code:
            p = cur.execute("SELECT processor_id FROM vendor.processors WHERE tenant_id=%s AND code=%s",
                            (tid, body.processor_code)).fetchone()
            if not p:
                raise Problem(404, "processor_not_found")
            processor_id = p["processor_id"]
        codes = regimes.for_tenant(cur, tid)
        if body.cyber_category and body.cyber_category not in regimes.get("cert_in")["incident_categories"]:
            raise Problem(422, "unknown_cyber_category", "use one of the CERT-In Annexure I types")
        if body.protected_systems:
            from dpdp.modules import security
            security.protected_codes(cur, tid, body.protected_systems)
        severity = body.severity or triage(body.nature, body.data_categories, body.affected_principals_est,
                                           body.involves_children, body.data_encrypted)
        due = body.aware_at + settings().breach_report_window
        inc = cur.execute(
            """INSERT INTO breach.incidents (tenant_id, reference_no, title, detected_at, aware_at, occurred_from, occurred_to,
                                             severity, nature, data_categories, affected_principals_est, involves_children,
                                             data_encrypted, processor_id, locations, root_cause, report_due_at,
                                             report_due_effective_at, is_drill, cyber_category, protected_system_codes)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s) RETURNING *""",
            (tid, f"{'DRILL' if body.is_drill else 'BR'}-{datetime.now(UTC):%Y}-{secrets.token_hex(3).upper()}", body.title, body.detected_at,
             body.aware_at, body.occurred_from, body.occurred_to, severity, body.nature, body.data_categories,
             body.affected_principals_est, body.involves_children, body.data_encrypted, processor_id, body.locations,
             due, due, body.is_drill, body.cyber_category, body.protected_systems)).fetchone()
        _timeline(cur, tid, inc["incident_id"], caller.actor, f"Incident reported: {body.description or body.title}")
        if "dpdp" in codes:
            _schedule_reminders(cur, tid, inc["incident_id"], due)
        _create_duties(cur, tid, inc, codes)
        if processor_id and not body.is_drill:
            cur.execute("UPDATE vendor.processors SET risk_score = least(100, risk_score + 20) WHERE processor_id=%s",
                        (processor_id,))
        if not body.is_drill:
            events.emit(cur, tid, "breach.v1", "breach.reported", inc["reference_no"],
                        {"reference_no": inc["reference_no"], "severity": severity, "report_due_at": due.isoformat()})
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="breach.report",
                     resource=f"breach:{inc['reference_no']}",
                     details={"severity": severity, "aware_at": body.aware_at, "is_drill": body.is_drill})
        return _view(cur, inc["incident_id"])


def _create_duties(cur: Cursor, tid, inc: dict, codes: list[str]) -> None:
    """One row per notification duty of each enabled law (GDPR Art. 33, CCPA 1798.82, ...)."""
    for d in regimes.breach_duties(codes, inc["aware_at"], inc["protected_system_codes"]):
        due = inc["report_due_effective_at"] if (d["regime"], d["recipient"]) == ("dpdp", "regulator") else d["due_at"]
        row = cur.execute("""INSERT INTO breach.obligations (tenant_id, incident_id, regime, recipient, label, ref, condition,
                                                             due_at, due_rule)
                             VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING obligation_id""",
                          (tid, inc["incident_id"], d["regime"], d["recipient"], d["label"], d["ref"], d["condition"], due,
                           d["due_rule"])).fetchone()
        if due and d["regime"] != "dpdp":  # DPDP keeps its own 48/24/6/0-hour reminders
            _schedule_duty(cur, tid, row["obligation_id"], due)


def _schedule_duty(cur: Cursor, tid, obligation_id, due: datetime) -> None:
    now = datetime.now(UTC)
    for hrs_before in (24, 0):
        at = due - timedelta(hours=hrs_before)
        if at > now:
            events.schedule(cur, tid, "breach.duty", obligation_id, at, {"hours_left": hrs_before})
        elif hrs_before == 0:  # already past due when recorded
            events.schedule(cur, tid, "breach.duty", obligation_id, now, {"hours_left": 0})


def _duties(cur: Cursor, incident_id) -> list[dict]:
    return cur.execute("""SELECT obligation_id, regime, recipient, label, ref, condition, due_at, due_rule, status, done_at,
                                 done_by, note FROM breach.obligations WHERE incident_id=%s
                          ORDER BY due_at NULLS LAST, regime, recipient""", (incident_id,)).fetchall()


def _view(cur: Cursor, incident_id) -> dict:
    i = cur.execute("SELECT * FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
    if not i:
        raise Problem(404, "incident_not_found")
    now = datetime.now(UTC)
    detailed = cur.execute("""SELECT sent_at FROM breach.intimations WHERE incident_id=%s AND recipient='board_detailed'
                              AND status='sent'""", (incident_id,)).fetchone()
    intimations = cur.execute("""SELECT intimation_id, recipient, status, approved_by, sent_at, external_ref
                                 FROM breach.intimations WHERE incident_id=%s ORDER BY created_at""", (incident_id,)).fetchall()
    counts = cur.execute("""SELECT count(*) AS total, count(notified_at) AS notified FROM breach.affected_principals
                            WHERE incident_id=%s""", (incident_id,)).fetchone()
    ext = cur.execute("SELECT * FROM breach.extensions WHERE incident_id=%s ORDER BY requested_at", (incident_id,)).fetchall()
    remaining = (i["report_due_effective_at"] - now).total_seconds() / 3600
    return {"incident_id": str(i["incident_id"]), "reference_no": i["reference_no"], "title": i["title"],
            "status": i["status"], "severity": i["severity"], "nature": i["nature"], "is_drill": i["is_drill"],
            "dismissed_reason": i["dismissed_reason"], "cyber_category": i["cyber_category"],
            "protected_systems": i["protected_system_codes"],
            "detected_at": i["detected_at"], "aware_at": i["aware_at"],
            "clock": {"report_due_at": i["report_due_at"], "report_due_effective_at": i["report_due_effective_at"],
                      "hours_remaining": round(remaining, 2) if not detailed else None,
                      "overdue": remaining < 0 and not detailed,
                      "detailed_report_sent_at": detailed["sent_at"] if detailed else None},
            "affected": {"estimated": i["affected_principals_est"], "identified": counts["total"],
                         "notified": counts["notified"]},
            "data_categories": i["data_categories"], "involves_children": i["involves_children"],
            "root_cause": i["root_cause"], "mitigation": i["mitigation"],
            "intimations": intimations, "extensions": ext, "obligations": _duties(cur, incident_id)}


@router.get("/{incident_id}")
def get_incident(incident_id: uuid.UUID, caller: Caller = Depends(require("breach:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return _view(cur, incident_id)


@router.get("")
def list_incidents(caller: Caller = Depends(require("breach:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT incident_id, reference_no, title, status, severity, aware_at, report_due_effective_at,
                                     is_drill
                              FROM breach.incidents WHERE tenant_id=%s ORDER BY aware_at DESC""",
                           (caller.tenant_id,)).fetchall()


class IncidentPatch(BaseModel):
    status: Literal["triage", "contained", "closed"] | None = None
    root_cause: str | None = None
    mitigation: str | None = None
    affected_principals_est: int | None = None
    dismissed_reason: str | None = Field(None, min_length=20, description="Why the incident is closed without a detailed "
                                         "report, e.g. investigation found no personal data was affected")
    note: str | None = None


@router.patch("/{incident_id}")
def update_incident(incident_id: uuid.UUID, body: IncidentPatch, caller: Caller = Depends(require("breach:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        cur_inc = cur.execute("SELECT status FROM breach.incidents WHERE incident_id=%s FOR UPDATE", (incident_id,)).fetchone()
        if not cur_inc:
            raise Problem(404, "incident_not_found")
        if body.status == "closed":
            filed = cur.execute("""SELECT 1 FROM breach.intimations WHERE incident_id=%s AND recipient='board_detailed'
                                   AND status='sent'""", (incident_id,)).fetchone()
            if not filed and not body.dismissed_reason:
                raise Problem(409, "detailed_report_pending",
                              "file the detailed report with the Board first, or give a dismissed_reason")
        if body.status == "closed" and not body.dismissed_reason:
            open_ = cur.execute("""SELECT regime, recipient FROM breach.obligations WHERE incident_id=%s AND regime <> 'dpdp'
                                    AND status='open'""", (incident_id,)).fetchall()
            if open_:
                raise Problem(409, "obligations_open", "mark each notification duty done or not required first",
                              open=[f"{o['regime']}:{o['recipient']}" for o in open_])
        elif body.status and cur_inc["status"] in ("intimated", "report_filed", "closed"):
            raise Problem(409, "status_regression", f"cannot move from {cur_inc['status']} back to {body.status}")
        fields = {k: v for k, v in body.model_dump().items() if v is not None and k != "note"}
        if fields:
            sets = ", ".join(f"{k}=%s" for k in fields)
            cur.execute(f"UPDATE breach.incidents SET {sets} WHERE incident_id=%s",  # nosec B608
                        (*fields.values(), incident_id))
        _timeline(cur, caller.tenant_id, incident_id, caller.actor, body.note or f"Updated {', '.join(fields)}")
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="breach.update",
                     resource=f"breach:{incident_id}", details=fields)
        return _view(cur, incident_id)


class AffectedIn(BaseModel):
    principal_refs: list[str] = Field(max_length=10_000)
    data_categories: list[str]


@router.post("/{incident_id}/affected")
def add_affected(incident_id: uuid.UUID, body: AffectedIn, caller: Caller = Depends(require("breach:admin"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        matched = 0
        for ref in body.principal_refs:
            p = identity.resolve(cur, tid, ref)
            if p:
                matched += cur.execute("""INSERT INTO breach.affected_principals (tenant_id, incident_id, principal_token,
                                                                                  data_categories)
                                          VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                                       (tid, incident_id, p["principal_token"], body.data_categories)).rowcount
        _timeline(cur, tid, incident_id, caller.actor, f"{matched} affected principals identified")
        return {"submitted": len(body.principal_refs), "matched": matched}


class DraftIn(BaseModel):
    recipient: Literal["principals", "board_initial", "board_supplement", "board_detailed", "processor", "cert_in",
                       "sectoral_regulator"]
    facts: dict = Field(default_factory=dict, description="Field values; incident data fills the rest")


def _prefill(cur: Cursor, tid, inc: dict, recipient: str) -> dict:
    t = cur.execute("SELECT legal_name, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
    when = f"{inc['occurred_from'] or inc['detected_at']:%d %b %Y}"
    base = {"data_fiduciary": t["legal_name"], "contact": t["dpo_contact"], "reference_no": inc["reference_no"]}
    if recipient == "board_initial":
        base.update({"nature": inc["nature"], "timing": {"occurred_from": inc["occurred_from"], "occurred_to": inc["occurred_to"],
                                                          "detected_at": inc["detected_at"], "aware_at": inc["aware_at"]},
                     "location": inc["locations"] or None,
                     "extent": {"data_categories": inc["data_categories"],
                                "affected_principals_est": inc["affected_principals_est"],
                                "involves_children": inc["involves_children"]}})
    if recipient == "principals":
        base.update({"when": when})
    if recipient == "board_detailed":
        base.update({"mitigation_measures": inc["mitigation"], "reasons": inc["root_cause"]})
        counts = cur.execute("""SELECT count(*) AS identified, count(notified_at) AS notified, min(notified_at) AS first_at,
                                       max(notified_at) AS last_at FROM breach.affected_principals WHERE incident_id=%s""",
                             (inc["incident_id"],)).fetchone()
        if counts["notified"]:
            base["principal_intimation_report"] = {
                "identified": counts["identified"], "notified": counts["notified"],
                "first_notified_at": counts["first_at"], "last_notified_at": counts["last_at"]}
    return {k: v for k, v in base.items() if v is not None}


@router.post("/{incident_id}/intimations", status_code=201)
def draft_intimation(incident_id: uuid.UUID, body: DraftIn, caller: Caller = Depends(require("breach:admin"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        inc = cur.execute("SELECT * FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
        if not inc:
            raise Problem(404, "incident_not_found")
        content = {**_prefill(cur, tid, inc, body.recipient), **body.facts}
        if body.recipient == "board_detailed":
            sent = cur.execute("""SELECT count(*) FILTER (WHERE notified_at IS NOT NULL) AS n, count(*) AS total
                                  FROM breach.affected_principals WHERE incident_id=%s""", (incident_id,)).fetchone()
            content.setdefault("principal_intimation_report", {"notified": sent["n"], "identified": sent["total"]})
        missing = [f for f in REQUIRED_FIELDS.get(body.recipient, []) if not content.get(f)]
        row = cur.execute("""INSERT INTO breach.intimations (tenant_id, incident_id, recipient, content, content_hash)
                             VALUES (%s,%s,%s,%s,%s) RETURNING intimation_id""",
                          (tid, incident_id, body.recipient, crypto.canonical_json(content).decode(),
                           crypto.sha256(crypto.canonical_json(content)))).fetchone()
        _timeline(cur, tid, incident_id, caller.actor, f"Drafted {body.recipient} intimation")
    return {"intimation_id": str(row["intimation_id"]), "recipient": body.recipient, "content": content,
            "missing_fields": missing, "ready_for_approval": not missing}


@router.post("/{incident_id}/intimations/{intimation_id}/approve")
def approve_intimation(incident_id: uuid.UUID, intimation_id: uuid.UUID, caller: Caller = Depends(require("breach:approve"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        it = cur.execute("SELECT * FROM breach.intimations WHERE intimation_id=%s AND incident_id=%s FOR UPDATE",
                         (intimation_id, incident_id)).fetchone()
        if not it:
            raise Problem(404, "intimation_not_found")
        missing = [f for f in REQUIRED_FIELDS.get(it["recipient"], []) if not it["content"].get(f)]
        if missing:
            raise Problem(422, "intimation_incomplete", missing_fields=missing)
        cur.execute("UPDATE breach.intimations SET status='approved', approved_by=%s, approved_at=now() WHERE intimation_id=%s",
                    (caller.actor, intimation_id))
        _timeline(cur, tid, incident_id, caller.actor, f"Approved {it['recipient']} intimation")
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="breach.intimation.approve",
                     resource=f"intimation:{intimation_id}", details={"content_hash": bytes(it["content_hash"]).hex()})
    return {"intimation_id": str(intimation_id), "status": "approved"}


class SendIn(BaseModel):
    external_ref: str | None = Field(None, description="Board portal acknowledgement number, if filed manually")


@router.post("/{incident_id}/intimations/{intimation_id}/send")
def send_intimation(incident_id: uuid.UUID, intimation_id: uuid.UUID, body: SendIn | None = None,
                    caller: Caller = Depends(require("breach:admin"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        it = cur.execute("SELECT * FROM breach.intimations WHERE intimation_id=%s AND incident_id=%s FOR UPDATE",
                         (intimation_id, incident_id)).fetchone()
        if not it:
            raise Problem(404, "intimation_not_found")
        if it["status"] != "approved":
            raise Problem(409, "not_approved", "a DPO must approve before sending")
        delivered = 0
        inc_row = cur.execute("SELECT is_drill FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
        drill = bool(inc_row and inc_row["is_drill"])
        if it["recipient"] == "principals" and drill:
            # Drill: count who would have been told, mark them, but queue nothing.
            delivered = cur.execute("""UPDATE breach.affected_principals SET notified_at=now()
                                       WHERE incident_id=%s AND notified_at IS NULL""", (incident_id,)).rowcount
        elif it["recipient"] == "principals":
            c = it["content"]
            for ap in cur.execute("""SELECT a.principal_token, p.preferred_locale FROM breach.affected_principals a
                                     JOIN identity.principals p USING (tenant_id, principal_token)
                                     WHERE a.incident_id=%s AND a.notified_at IS NULL""", (incident_id,)).fetchall():
                notify.queue(cur, tid, principal_token=ap["principal_token"], template="breach_principal",
                             locale=ap["preferred_locale"], channel="email",
                             params={"org": c["data_fiduciary"], "description": c["description"], "when": c["when"],
                                     "consequences": c["consequences"], "mitigation": c["mitigation"],
                                     "safety_steps": c["safety_steps"], "dpo_email": c["contact"].get("email", "")},
                             ref_type="breach", ref_id=incident_id)
                cur.execute("""UPDATE breach.affected_principals SET notified_at=now()
                               WHERE incident_id=%s AND principal_token=%s""", (incident_id, ap["principal_token"]))
                delivered += 1
        ext_ref = "DRILL (not filed)" if drill else (body.external_ref if body else None)
        cur.execute("UPDATE breach.intimations SET status='sent', sent_at=now(), external_ref=%s WHERE intimation_id=%s",
                    (ext_ref, intimation_id))
        new_status = {"board_initial": "intimated", "board_detailed": "report_filed"}.get(it["recipient"])
        if new_status:
            cur.execute("UPDATE breach.incidents SET status=%s WHERE incident_id=%s", (new_status, incident_id))
        dpdp_duty = {"board_detailed": "regulator", "principals": "principals"}.get(it["recipient"])
        if dpdp_duty:
            cur.execute("""UPDATE breach.obligations SET status='done', done_at=now(), done_by=%s, note='intimation sent'
                           WHERE incident_id=%s AND regime='dpdp' AND recipient=%s AND status='open'""",
                        (caller.actor, incident_id, dpdp_duty))
        if it["recipient"] == "board_detailed":
            cur.execute("UPDATE core.timers SET status='cancelled' WHERE kind='breach.reminder' AND ref_id=%s AND status='scheduled'",
                        (incident_id,))
        _timeline(cur, tid, incident_id, caller.actor,
                  f"{'Simulated' if drill else 'Sent'} {it['recipient']} intimation ({delivered} principal notices)")
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="breach.intimation.send",
                     resource=f"intimation:{intimation_id}", details={"recipient": it["recipient"], "delivered": delivered})
        return {"intimation_id": str(intimation_id), "status": "sent", "principal_notices": delivered,
                "incident": _view(cur, incident_id)}


class ExtensionIn(BaseModel):
    reason: str = Field(min_length=10)
    requested_until: datetime


@router.post("/{incident_id}/extensions", status_code=201)
def request_extension(incident_id: uuid.UUID, body: ExtensionIn, caller: Caller = Depends(require("breach:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        row = cur.execute("""INSERT INTO breach.extensions (tenant_id, incident_id, reason, requested_until)
                             VALUES (%s,%s,%s,%s) RETURNING *""",
                          (caller.tenant_id, incident_id, body.reason, body.requested_until)).fetchone()
        _timeline(cur, caller.tenant_id, incident_id, caller.actor, f"Extension requested until {body.requested_until}")
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="breach.extension.request",
                     resource=f"breach:{incident_id}", details={"until": body.requested_until})
    return row


class ExtensionDecisionIn(BaseModel):
    decision: Literal["granted", "denied"]
    granted_until: datetime | None = None
    board_ref: str | None = None


@router.post("/{incident_id}/extensions/{extension_id}/decision")
def record_extension_decision(incident_id: uuid.UUID, extension_id: uuid.UUID, body: ExtensionDecisionIn,
                              caller: Caller = Depends(require("breach:admin"))):
    if body.decision == "granted" and not body.granted_until:
        raise Problem(422, "granted_until_required")
    with db.tx(caller.tenant_id, caller.actor) as cur:
        cur.execute("""UPDATE breach.extensions SET board_decision=%s, decided_at=now(), granted_until=%s
                       WHERE extension_id=%s AND incident_id=%s""",
                    (body.decision, body.granted_until, extension_id, incident_id))
        if body.decision == "granted":
            cur.execute("UPDATE breach.incidents SET report_due_effective_at=%s WHERE incident_id=%s",
                        (body.granted_until, incident_id))
            _schedule_reminders(cur, caller.tenant_id, incident_id, body.granted_until)
        _timeline(cur, caller.tenant_id, incident_id, caller.actor, f"Board {body.decision} extension", body.board_ref)
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="breach.extension.decision",
                     resource=f"breach:{incident_id}", details=body.model_dump())
        return _view(cur, incident_id)


@router.get("/{incident_id}/evidence-pack")
def evidence_pack(incident_id: uuid.UUID, caller: Caller = Depends(require("breach:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        view = _view(cur, incident_id)
        view["timeline"] = cur.execute("SELECT at, actor, entry, evidence_ref FROM breach.timeline WHERE incident_id=%s ORDER BY at",
                                       (incident_id,)).fetchall()
        view["intimation_contents"] = cur.execute("""SELECT recipient, content, encode(content_hash,'hex') AS content_hash,
                                                     approved_by, approved_at, sent_at, external_ref
                                                     FROM breach.intimations WHERE incident_id=%s ORDER BY created_at""",
                                                  (incident_id,)).fetchall()
    payload = json.loads(crypto.canonical_json(view))
    return {"evidence": payload, "sha256": crypto.sha256(crypto.canonical_json(payload)).hex(),
            "signature": crypto.sign(crypto.canonical_json(payload)).hex(), "key_id": crypto.key_id()}


def fire_reminder(cur: Cursor, tid, incident_id, hours_left: int) -> None:
    i = cur.execute("SELECT reference_no, status FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
    if not i or i["status"] in ("report_filed", "closed"):
        return
    msg = "Detailed report deadline reached" if hours_left == 0 else f"{hours_left} hours left to file the detailed report"
    _timeline(cur, tid, incident_id, "breach-clock", msg)
    events.emit(cur, tid, "breach.v1", "breach.deadline", i["reference_no"], {"hours_left": hours_left})
    audit.record(cur, tid, actor_type="system", actor_id="breach-clock", action="breach.reminder",
                 resource=f"breach:{i['reference_no']}", outcome="error" if hours_left == 0 else "success",
                 details={"hours_left": hours_left})


class DutyIn(BaseModel):
    status: Literal["done", "not_required"]
    note: str = Field(min_length=5, description="What was sent and its reference, or why it was not required "
                                               "(e.g. risk assessed as unlikely; GDPR Art. 33(5) needs this documented)")
    done_at: datetime | None = None


@router.post("/{incident_id}/obligations/{obligation_id}")
def complete_duty(incident_id: uuid.UUID, obligation_id: uuid.UUID, body: DutyIn,
                  caller: Caller = Depends(require("breach:admin"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        d = cur.execute("""UPDATE breach.obligations SET status=%s, done_at=%s, done_by=%s, note=%s
                           WHERE incident_id=%s AND obligation_id=%s AND status='open' RETURNING *""",
                        (body.status, body.done_at or datetime.now(UTC), caller.actor, body.note, incident_id,
                         obligation_id)).fetchone()
        if not d:
            raise Problem(404, "open_obligation_not_found")
        events.cancel(cur, tid, "breach.duty", obligation_id)
        if body.status == "done":
            # Duties whose clock starts when this one is done (CCPA: Attorney General within 15 days of notifying people).
            for f in cur.execute("""SELECT obligation_id, regime, recipient FROM breach.obligations WHERE incident_id=%s
                                    AND status='open' AND due_rule=%s""",
                                 (incident_id, f"after:{d['recipient']}_notified")).fetchall():
                due = regimes.follow_on_due(f["regime"], f["recipient"], d["done_at"])
                cur.execute("UPDATE breach.obligations SET due_at=%s WHERE obligation_id=%s", (due, f["obligation_id"]))
                if due:
                    _schedule_duty(cur, tid, f["obligation_id"], due)
        _timeline(cur, tid, incident_id, caller.actor,
                  f"{d['regime']} {d['recipient']}: {body.status.replace('_', ' ')}. {body.note}")
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="breach.duty." + body.status,
                     resource=f"breach_duty:{obligation_id}", details={"regime": d["regime"], "recipient": d["recipient"]})
        return _view(cur, incident_id)


def fire_duty(cur: Cursor, tid, obligation_id, hours_left: int) -> None:
    d = cur.execute("""SELECT o.*, i.reference_no, i.is_drill FROM breach.obligations o JOIN breach.incidents i USING (incident_id)
                       WHERE o.obligation_id=%s""", (obligation_id,)).fetchone()
    if not d or d["status"] != "open":
        return
    msg = f"{d['label']} ({d['regime']}): " + ("deadline reached" if hours_left == 0 else f"{hours_left} hours left")
    _timeline(cur, tid, d["incident_id"], "breach-clock", msg)
    if not d["is_drill"]:
        events.emit(cur, tid, "breach.v1", "breach.deadline", d["reference_no"],
                    {"hours_left": hours_left, "regime": d["regime"], "recipient": d["recipient"]})
    audit.record(cur, tid, actor_type="system", actor_id="breach-clock", action="breach.duty.reminder",
                 resource=f"breach:{d['reference_no']}", outcome="error" if hours_left == 0 else "success",
                 details={"hours_left": hours_left, "regime": d["regime"], "recipient": d["recipient"]})


@router.get("/{incident_id}/cert-in-report")
def cert_in_report(incident_id: uuid.UUID, caller: Caller = Depends(require("breach:admin", "security:admin", "audit:read"))):
    """The facts CERT-In asks for, gathered from the incident record, for the 6-hour report."""
    from dpdp.modules import security
    with db.tx(caller.tenant_id, caller.actor) as cur:
        inc = cur.execute("SELECT * FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
        if not inc:
            raise Problem(404, "incident_not_found")
        return security.cert_in_facts(cur, caller.tenant_id, inc)


@router.get("/{incident_id}/drill-report")
def drill_report(incident_id: uuid.UUID, caller: Caller = Depends(require("breach:admin", "audit:read"))):
    """Go-live gate check: did the team get from awareness to a complete detailed report inside the window?"""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        i = cur.execute("SELECT * FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
        if not i:
            raise Problem(404, "incident_not_found")
        rows = cur.execute("""SELECT recipient, created_at, approved_at, sent_at FROM breach.intimations
                              WHERE incident_id=%s ORDER BY created_at""", (incident_id,)).fetchall()
        counts = cur.execute("""SELECT count(*) AS total, count(notified_at) AS notified FROM breach.affected_principals
                                WHERE incident_id=%s""", (incident_id,)).fetchone()
    aware = i["aware_at"]

    def hrs(t):
        return round((t - aware).total_seconds() / 3600, 2) if t else None

    steps = [{"recipient": r["recipient"], "drafted_h": hrs(r["created_at"]), "approved_h": hrs(r["approved_at"]),
              "sent_h": hrs(r["sent_at"])} for r in rows]
    sent = {r["recipient"]: r["sent_at"] for r in rows if r["sent_at"]}
    window_h = (i["report_due_effective_at"] - aware).total_seconds() / 3600
    checks = {
        "board_initial_sent": "board_initial" in sent,
        "principals_informed": counts["total"] > 0 and counts["notified"] == counts["total"],
        "detailed_report_within_window": "board_detailed" in sent and hrs(sent["board_detailed"]) <= window_h,
    }
    report = {"reference_no": i["reference_no"], "is_drill": i["is_drill"], "aware_at": aware,
              "window_hours": round(window_h, 2), "steps": steps, "affected": counts, "checks": checks,
              "passed": all(checks.values())}
    payload = crypto.canonical_json(json.loads(crypto.canonical_json(report)))
    return {**json.loads(payload), "signature": crypto.sign(payload).hex(), "key_id": crypto.key_id()}
