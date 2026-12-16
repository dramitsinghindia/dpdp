"""Data Principal Rights (DSAR) and Grievance Redressal (Sections 11-14; Rules 9, 14).

Requests arrive from the organisation's apps or portal after the principal is authenticated through
the same channel used at collection. SLA clocks run as durable timers with 50% / 80% warnings and
DPO escalation at breach; grievances can never be given more than 90 days (Rule 14).
"""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp.config import settings
from dpdp.core import audit, crypto, db, events, notify
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import identity

router = APIRouter(prefix="/v1/rights", tags=["rights"])

RequestType = Literal["access", "correction", "completion", "updating", "erasure", "nomination", "grievance"]


class RequestIn(BaseModel):
    principal_ref: str
    type: RequestType
    channel: str = "portal"
    locale: str = "en-IN"
    acting_as: Literal["self", "guardian", "nominee"] = "self"
    actor_ref: str | None = None
    details: dict = Field(default_factory=dict,
                          description="correction: {'fields': {...new values}}; nomination: {'nominee_name','nominee_contact'}; "
                                      "grievance: {'subject','description'}; erasure: {'purposes': [...]} optional")


def _reference(cur: Cursor, tenant_id, kind: str) -> str:
    prefix = "GRV" if kind == "grievance" else "DSAR"
    return f"{prefix}-{datetime.now(timezone.utc):%Y}-{secrets.token_hex(4).upper()}"


def _mapped_assets(cur: Cursor, tenant_id, token: str) -> list[dict]:
    """Assets that hold data for purposes this principal has (or had) consented to, plus legitimate-use purposes."""
    return cur.execute("""SELECT DISTINCT a.asset_id, a.locator, a.data_category, s.code AS system
                          FROM inventory.asset_purposes ap
                          JOIN inventory.data_assets a USING (asset_id)
                          JOIN inventory.systems s ON s.system_id = a.system_id
                          JOIN consent.purposes p ON p.purpose_id = ap.purpose_id
                          WHERE ap.tenant_id=%s AND (p.lawful_basis='legitimate_use' OR EXISTS (
                               SELECT 1 FROM consent.consent_state cs WHERE cs.tenant_id=ap.tenant_id
                                AND cs.principal_token=%s AND cs.purpose_id=ap.purpose_id))""",
                       (tenant_id, token)).fetchall()


@router.post("/requests", status_code=201)
def create_request(body: RequestIn, caller: Caller = Depends(require("rights:write", "rights:admin"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        principal = identity.resolve(cur, tid, body.principal_ref)
        if not principal:
            raise Problem(404, "principal_not_found", "no personal data held for this identifier")
        return create_for_principal(cur, tid, principal, body, caller.actor)


def create_for_principal(cur: Cursor, tid, principal: dict, body: RequestIn, actor_name: str) -> dict:
    if True:
        token = principal["principal_token"]
        actor_token = None
        if body.acting_as != "self":
            if not body.actor_ref:
                raise Problem(422, "actor_required")
            actor = identity.resolve(cur, tid, body.actor_ref)
            if body.acting_as == "guardian":
                ok = actor and cur.execute("""SELECT 1 FROM identity.guardian_verifications WHERE tenant_id=%s
                                              AND child_token=%s AND guardian_token=%s AND status='verified'""",
                                           (tid, token, actor["principal_token"])).fetchone()
                if not ok:
                    raise Problem(403, "guardian_not_verified")
            if body.acting_as == "nominee":
                ok = cur.execute("""SELECT 1 FROM rights.nominations WHERE tenant_id=%s AND principal_token=%s
                                    AND status='invoked'""", (tid, token)).fetchone()
                if not ok:
                    raise Problem(403, "nomination_not_invoked", "a nominee acts only after the nomination is invoked")
            actor_token = actor["principal_token"] if actor else None

        sla = settings().default_dsar_sla
        if body.type == "grievance":
            sla = min(sla, settings().grievance_max)
        received = datetime.now(timezone.utc)
        due = received + sla
        details = dict(body.details)
        if body.type in ("correction", "completion", "updating") and "fields" in details:
            details = {"fields_enc": crypto.encrypt_json(tid, details.pop("fields")).hex(), **details}
        if body.type == "nomination":
            details = {}
        ref = _reference(cur, tid, body.type)
        req = cur.execute(
            """INSERT INTO rights.requests (tenant_id, reference_no, principal_token, acting_as, actor_token, type, channel,
                                            locale, details, received_at, due_at, status)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'received') RETURNING *""",
            (tid, ref, token, body.acting_as, actor_token, body.type, body.channel, body.locale, json.dumps(details),
             received, due)).fetchone()
        rid = req["request_id"]
        for frac, mark in ((0.5, "warn_50"), (0.8, "warn_80"), (1.0, "breached")):
            events.schedule(cur, tid, "dsar.sla", rid, received + sla * frac, {"mark": mark})
        notify.queue(cur, tid, principal_token=token, template="dsar_ack", locale=body.locale, channel="email",
                     params={"reference_no": ref, "type": body.type, "received_at": received.strftime("%d %b %Y"),
                             "due_at": due.strftime("%d %b %Y")}, ref_type="rights_request", ref_id=rid)
        audit.record(cur, tid, actor_type="principal", actor_id=actor_name, action=f"rights.{body.type}.received",
                     resource=f"rights_request:{ref}", details={"principal_token": token, "due_at": due.isoformat()})
        _start_fulfilment(cur, tid, req, body, principal, actor_name)
        return _view(cur, rid)


def _start_fulfilment(cur: Cursor, tid, req: dict, body: RequestIn, principal: dict, actor_name: str) -> None:
    from dpdp.modules import consent, lifecycle
    token, rid = principal["principal_token"], req["request_id"]
    if body.type in ("access", "correction", "completion", "updating"):
        action = "export" if body.type == "access" else "correct"
        for a in _mapped_assets(cur, tid, token):
            cur.execute("""INSERT INTO rights.fulfilment_tasks (tenant_id, request_id, asset_id, action)
                           VALUES (%s,%s,%s,%s)""", (tid, rid, a["asset_id"], action))
        cur.execute("UPDATE rights.requests SET status='in_progress' WHERE request_id=%s", (rid,))
    elif body.type == "erasure":
        purposes = body.details.get("purposes")
        consent.withdraw_purposes(cur, tid, token, purposes, actor=actor_name, channel="dsar")
        lifecycle.create_cascade(cur, tid, token=token, trigger_type="dsar", trigger_ref=req["reference_no"],
                                 purpose_codes=purposes, mode="erase", include_processors=True, actor=actor_name,
                                 deadline=req["due_at"])
        cur.execute("""UPDATE rights.requests SET status = CASE WHEN status='received' THEN 'awaiting_processor' ELSE status END
                       WHERE request_id=%s""", (rid,))
    elif body.type == "nomination":
        d = body.details
        if not d.get("nominee_name") or not d.get("nominee_contact"):
            raise Problem(422, "nominee_required")
        cur.execute("UPDATE rights.nominations SET status='revoked' WHERE tenant_id=%s AND principal_token=%s AND status='active'",
                    (tid, token))
        cur.execute("""INSERT INTO rights.nominations (tenant_id, principal_token, nominee_name_ciphertext,
                                                       nominee_contact_ciphertext) VALUES (%s,%s,%s,%s)""",
                    (tid, token, crypto.encrypt(tid, d["nominee_name"].encode()),
                     crypto.encrypt_json(tid, d["nominee_contact"])))
        _close(cur, tid, rid, "fulfilled", "Nomination recorded.", "system")
    else:  # grievance
        cur.execute("UPDATE rights.requests SET status='in_progress' WHERE request_id=%s", (rid,))


def _view(cur: Cursor, request_id) -> dict:
    r = cur.execute("SELECT * FROM rights.requests WHERE request_id=%s", (request_id,)).fetchone()
    if not r:
        raise Problem(404, "request_not_found")
    tasks = cur.execute("""SELECT t.task_id, t.action, t.status, t.exception_reason, a.locator, s.code AS system
                           FROM rights.fulfilment_tasks t LEFT JOIN inventory.data_assets a USING (asset_id)
                           LEFT JOIN inventory.systems s ON s.system_id = a.system_id
                           WHERE t.request_id=%s ORDER BY s.code, a.locator""", (request_id,)).fetchall()
    sla = cur.execute("SELECT event, at FROM rights.sla_events WHERE request_id=%s ORDER BY at", (request_id,)).fetchall()
    details = {k: v for k, v in r["details"].items() if not k.endswith("_enc")}
    return {"request_id": str(r["request_id"]), "reference_no": r["reference_no"], "type": r["type"],
            "status": r["status"], "principal_token": r["principal_token"], "acting_as": r["acting_as"],
            "channel": r["channel"], "received_at": r["received_at"], "due_at": r["due_at"], "closed_at": r["closed_at"],
            "escalation_level": r["escalation_level"], "details": details, "outcome": r["outcome"],
            "tasks": tasks, "sla_events": sla}


@router.get("/requests")
def list_requests(status: str | None = None, overdue: bool = False,
                  caller: Caller = Depends(require("rights:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        q = "SELECT request_id, reference_no, type, status, received_at, due_at, escalation_level FROM rights.requests WHERE tenant_id=%s"
        params: list = [caller.tenant_id]
        if status:
            q += " AND status=%s"
            params.append(status)
        if overdue:
            q += " AND closed_at IS NULL AND due_at < now()"
        return cur.execute(q + " ORDER BY due_at", params).fetchall()


@router.get("/requests/{request_id}")
def get_request(request_id: uuid.UUID, caller: Caller = Depends(require("rights:admin", "rights:write", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return _view(cur, request_id)


@router.get("/requests/{request_id}/access-report")
def access_report(request_id: uuid.UUID, caller: Caller = Depends(require("rights:admin", "rights:write"))):
    """Section 11: summary of personal data, processing activities, and every fiduciary and
    processor it was shared with."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        r = cur.execute("SELECT * FROM rights.requests WHERE request_id=%s AND type='access'", (request_id,)).fetchone()
        if not r:
            raise Problem(404, "request_not_found")
        token = r["principal_token"]
        consents = cur.execute("""SELECT p.code AS purpose, p.title, s.status, s.updated_at FROM consent.consent_state s
                                  JOIN consent.purposes p USING (purpose_id) WHERE s.tenant_id=%s AND s.principal_token=%s
                                  ORDER BY p.code""", (tid, token)).fetchall()
        assets = _mapped_assets(cur, tid, token)
        shared = cur.execute("""SELECT DISTINCT v.legal_name, v.code, v.processing_locations FROM inventory.lineage_edges e
                                JOIN vendor.processors v ON v.processor_id = e.to_processor_id
                                WHERE e.tenant_id=%s AND e.from_asset = ANY(%s)""",
                             (tid, [a["asset_id"] for a in assets])).fetchall()
        audit.record(cur, tid, actor_type="service", actor_id=caller.actor, action="rights.access.report",
                     resource=f"rights_request:{r['reference_no']}")
    return {"reference_no": r["reference_no"], "generated_at": datetime.now(timezone.utc),
            "processing": consents,
            "data_categories": sorted({a["data_category"] for a in assets}),
            "held_in": [{"system": a["system"], "category": a["data_category"]} for a in assets],
            "shared_with": [{"processor": s["legal_name"], "locations": s["processing_locations"]} for s in shared]}


class TaskUpdateIn(BaseModel):
    status: Literal["done", "excepted", "failed"]
    exception_reason: str | None = None
    receipt: dict = {}


@router.post("/requests/{request_id}/tasks/{task_id}")
def update_task(request_id: uuid.UUID, task_id: uuid.UUID, body: TaskUpdateIn,
                caller: Caller = Depends(require("rights:admin", "rights:write"))):
    if body.status == "excepted" and not body.exception_reason:
        raise Problem(422, "reason_required", "every exception needs a reason the principal can be told")
    with db.tx(caller.tenant_id, caller.actor) as cur:
        n = cur.execute("""UPDATE rights.fulfilment_tasks SET status=%s, exception_reason=%s, receipt=%s, updated_at=now()
                           WHERE tenant_id=%s AND request_id=%s AND task_id=%s""",
                        (body.status, body.exception_reason, json.dumps(body.receipt), caller.tenant_id, request_id,
                         task_id)).rowcount
        if not n:
            raise Problem(404, "task_not_found")
        audit.record(cur, caller.tenant_id, actor_type="service", actor_id=caller.actor, action="rights.task.update",
                     resource=f"rights_task:{task_id}", details={"status": body.status})
        return _view(cur, request_id)


class CloseIn(BaseModel):
    status: Literal["fulfilled", "partially_fulfilled", "rejected"]
    summary: str


def _close(cur: Cursor, tid, request_id, status: str, summary: str, actor: str) -> None:
    r = cur.execute("""UPDATE rights.requests SET status=%s, closed_at=now(), outcome=%s
                       WHERE request_id=%s AND closed_at IS NULL RETURNING *""",
                    (status, json.dumps({"summary": summary}), request_id)).fetchone()
    if not r:
        return
    cur.execute("UPDATE core.timers SET status='cancelled' WHERE kind='dsar.sla' AND ref_id=%s AND status='scheduled'",
                (request_id,))
    notify.queue(cur, tid, principal_token=r["principal_token"], template="dsar_closed", locale=r["locale"],
                 channel="email", params={"reference_no": r["reference_no"], "status": status, "summary": summary},
                 ref_type="rights_request", ref_id=request_id)
    audit.record(cur, tid, actor_type="service", actor_id=actor, action="rights.request.close",
                 resource=f"rights_request:{r['reference_no']}",
                 details={"status": status, "within_sla": r["closed_at"] <= r["due_at"]})


@router.post("/requests/{request_id}/close")
def close_request(request_id: uuid.UUID, body: CloseIn, caller: Caller = Depends(require("rights:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        open_tasks = cur.execute("SELECT count(*) AS n FROM rights.fulfilment_tasks WHERE request_id=%s AND status='open'",
                                 (request_id,)).fetchone()["n"]
        if open_tasks and body.status == "fulfilled":
            raise Problem(409, "tasks_open", f"{open_tasks} fulfilment tasks are still open")
        _close(cur, caller.tenant_id, request_id, body.status, body.summary, caller.actor)
        return _view(cur, request_id)


@router.post("/requests/{request_id}/escalate")
def escalate(request_id: uuid.UUID, caller: Caller = Depends(require("rights:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        _escalate(cur, caller.tenant_id, request_id, caller.actor, "manual")
        return _view(cur, request_id)


def _escalate(cur: Cursor, tid, request_id, actor: str, why: str) -> None:
    cur.execute("UPDATE rights.requests SET escalation_level = least(escalation_level + 1, 2) WHERE request_id=%s",
                (request_id,))
    cur.execute("INSERT INTO rights.sla_events (tenant_id, request_id, event) VALUES (%s,%s,%s)",
                (tid, request_id, f"escalated_{why}"))
    audit.record(cur, tid, actor_type="system", actor_id=actor, action="rights.escalate",
                 resource=f"rights_request:{request_id}", details={"why": why})


def fire_sla(cur: Cursor, tid, request_id, mark: str) -> None:
    r = cur.execute("SELECT closed_at FROM rights.requests WHERE request_id=%s", (request_id,)).fetchone()
    if not r or r["closed_at"]:
        return
    cur.execute("INSERT INTO rights.sla_events (tenant_id, request_id, event) VALUES (%s,%s,%s)", (tid, request_id, mark))
    if mark == "breached":
        _escalate(cur, tid, request_id, "sla-timer", "sla_breached")


def on_cascade_finished(cur: Cursor, tid, reference_no: str, cascade_status: str, cascade_id: str) -> None:
    r = cur.execute("SELECT request_id FROM rights.requests WHERE tenant_id=%s AND reference_no=%s",
                    (tid, reference_no)).fetchone()
    if not r:
        return
    status = "fulfilled" if cascade_status == "completed" else "partially_fulfilled"
    summary = ("Your personal data has been erased from our systems and our processors."
               if status == "fulfilled" else
               "Your data has been erased except where another law requires us to keep it or it is under a legal hold; "
               "that data is restricted and will be erased when the obligation ends.")
    _close(cur, tid, r["request_id"], status, summary, f"cascade:{cascade_id}")
