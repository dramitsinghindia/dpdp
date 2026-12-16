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
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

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


def _timeline(cur: Cursor, tid, incident_id, actor: str, entry: str, evidence_ref: str | None = None) -> None:
    cur.execute("INSERT INTO breach.timeline (tenant_id, incident_id, actor, entry, evidence_ref) VALUES (%s,%s,%s,%s,%s)",
                (tid, incident_id, actor, entry, evidence_ref))


def _schedule_reminders(cur: Cursor, tid, incident_id, due: datetime) -> None:
    cur.execute("UPDATE core.timers SET status='cancelled' WHERE kind='breach.reminder' AND ref_id=%s AND status='scheduled'",
                (incident_id,))
    for hrs_before in (48, 24, 6, 0):
        at = due - timedelta(hours=hrs_before)
        if at > datetime.now(timezone.utc):
            events.schedule(cur, tid, "breach.reminder", incident_id, at, {"hours_left": hrs_before})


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
        severity = body.severity or triage(body.nature, body.data_categories, body.affected_principals_est,
                                           body.involves_children, body.data_encrypted)
        due = body.aware_at + settings().breach_report_window
        inc = cur.execute(
            """INSERT INTO breach.incidents (tenant_id, reference_no, title, detected_at, aware_at, occurred_from, occurred_to,
                                             severity, nature, data_categories, affected_principals_est, involves_children,
                                             data_encrypted, processor_id, locations, root_cause, report_due_at,
                                             report_due_effective_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,%s,%s) RETURNING *""",
            (tid, f"BR-{datetime.now(timezone.utc):%Y}-{secrets.token_hex(3).upper()}", body.title, body.detected_at,
             body.aware_at, body.occurred_from, body.occurred_to, severity, body.nature, body.data_categories,
             body.affected_principals_est, body.involves_children, body.data_encrypted, processor_id, body.locations,
             due, due)).fetchone()
        _timeline(cur, tid, inc["incident_id"], caller.actor, f"Incident reported: {body.description or body.title}")
        _schedule_reminders(cur, tid, inc["incident_id"], due)
        if processor_id:
            cur.execute("UPDATE vendor.processors SET risk_score = least(100, risk_score + 20) WHERE processor_id=%s",
                        (processor_id,))
        events.emit(cur, tid, "breach.v1", "breach.reported", inc["reference_no"],
                    {"reference_no": inc["reference_no"], "severity": severity, "report_due_at": due.isoformat()})
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="breach.report",
                     resource=f"breach:{inc['reference_no']}", details={"severity": severity, "aware_at": body.aware_at})
        return _view(cur, inc["incident_id"])


def _view(cur: Cursor, incident_id) -> dict:
    i = cur.execute("SELECT * FROM breach.incidents WHERE incident_id=%s", (incident_id,)).fetchone()
    if not i:
        raise Problem(404, "incident_not_found")
    now = datetime.now(timezone.utc)
    detailed = cur.execute("""SELECT sent_at FROM breach.intimations WHERE incident_id=%s AND recipient='board_detailed'
                              AND status='sent'""", (incident_id,)).fetchone()
    intimations = cur.execute("""SELECT intimation_id, recipient, status, approved_by, sent_at, external_ref
                                 FROM breach.intimations WHERE incident_id=%s ORDER BY created_at""", (incident_id,)).fetchall()
    counts = cur.execute("""SELECT count(*) AS total, count(notified_at) AS notified FROM breach.affected_principals
                            WHERE incident_id=%s""", (incident_id,)).fetchone()
    ext = cur.execute("SELECT * FROM breach.extensions WHERE incident_id=%s ORDER BY requested_at", (incident_id,)).fetchall()
    remaining = (i["report_due_effective_at"] - now).total_seconds() / 3600
    return {"incident_id": str(i["incident_id"]), "reference_no": i["reference_no"], "title": i["title"],
            "status": i["status"], "severity": i["severity"], "nature": i["nature"],
            "detected_at": i["detected_at"], "aware_at": i["aware_at"],
            "clock": {"report_due_at": i["report_due_at"], "report_due_effective_at": i["report_due_effective_at"],
                      "hours_remaining": round(remaining, 2) if not detailed else None,
                      "overdue": remaining < 0 and not detailed,
                      "detailed_report_sent_at": detailed["sent_at"] if detailed else None},
            "affected": {"estimated": i["affected_principals_est"], "identified": counts["total"],
                         "notified": counts["notified"]},
            "data_categories": i["data_categories"], "involves_children": i["involves_children"],
            "root_cause": i["root_cause"], "mitigation": i["mitigation"],
            "intimations": intimations, "extensions": ext}


@router.get("/{incident_id}")
def get_incident(incident_id: uuid.UUID, caller: Caller = Depends(require("breach:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return _view(cur, incident_id)


@router.get("")
def list_incidents(caller: Caller = Depends(require("breach:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT incident_id, reference_no, title, status, severity, aware_at, report_due_effective_at
                              FROM breach.incidents WHERE tenant_id=%s ORDER BY aware_at DESC""",
                           (caller.tenant_id,)).fetchall()


class IncidentPatch(BaseModel):
    status: Literal["triage", "contained", "closed"] | None = None
    root_cause: str | None = None
    mitigation: str | None = None
    affected_principals_est: int | None = None
    note: str | None = None


@router.patch("/{incident_id}")
def update_incident(incident_id: uuid.UUID, body: IncidentPatch, caller: Caller = Depends(require("breach:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        fields = {k: v for k, v in body.model_dump().items() if v is not None and k != "note"}
        if fields:
            sets = ", ".join(f"{k}=%s" for k in fields)
            cur.execute(f"UPDATE breach.incidents SET {sets} WHERE incident_id=%s", (*fields.values(), incident_id))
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
    return base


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
        if it["recipient"] == "principals":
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
        cur.execute("UPDATE breach.intimations SET status='sent', sent_at=now(), external_ref=%s WHERE intimation_id=%s",
                    (body.external_ref if body else None, intimation_id))
        new_status = {"board_initial": "intimated", "board_detailed": "report_filed"}.get(it["recipient"])
        if new_status:
            cur.execute("UPDATE breach.incidents SET status=%s WHERE incident_id=%s", (new_status, incident_id))
        if it["recipient"] == "board_detailed":
            cur.execute("UPDATE core.timers SET status='cancelled' WHERE kind='breach.reminder' AND ref_id=%s AND status='scheduled'",
                        (incident_id,))
        _timeline(cur, tid, incident_id, caller.actor, f"Sent {it['recipient']} intimation ({delivered} principal notices)")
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
            "signature": crypto.sign(crypto.canonical_json(payload)).hex(), "key_id": settings().signing_key_id}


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
