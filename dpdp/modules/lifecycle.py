"""Automated Retention and Erasure Engine (Section 8(7)-(8); Rule 8, Third Schedule).

* Retention policies per (purpose, data categories) with statutory overrides.
* Inactivity sweep -> 48-hour pre-erasure notice -> durable timer -> erasure, cancelled by any activity.
* Cascading erasure across internal systems and processors with signed receipts.
* Legal holds that restrict instead of erase, and resume the cascade when released.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp.config import settings
from dpdp.core import audit, db, events, notify
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import identity

router = APIRouter(tags=["retention-erasure"])

_ISO_DUR = re.compile(r"^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$")


def iso_duration(s: str) -> timedelta:
    """Subset of ISO 8601 durations (years = 365 days, months = 30 days)."""
    m = _ISO_DUR.match(s)
    if not m or s in ("P", "PT"):
        raise Problem(422, "bad_duration", s)
    y, mo, d, h, mi = (int(x or 0) for x in m.groups())
    return timedelta(days=365 * y + 30 * mo + d, hours=h, minutes=mi)


# ============================================================== policies and holds
class Override(BaseModel):
    law: str
    categories: list[str]
    retain: str
    action: Literal["restrict"] = "restrict"


class PolicyIn(BaseModel):
    code: str
    purpose: str | None = None
    data_categories: list[str]
    basis: Literal["inactivity", "consent_withdrawn", "purpose_complete", "statutory"]
    duration: str = Field(description="ISO 8601, e.g. P3Y")
    pre_erasure_notice: str = "PT48H"
    action: Literal["erase", "anonymise", "pseudonymise"] = "erase"
    statutory_overrides: list[Override] = []


@router.post("/v1/retention-policies", status_code=201)
def create_policy(body: PolicyIn, caller: Caller = Depends(require("lifecycle:admin"))):
    from dpdp.modules.consent import purpose_by_code
    notice = iso_duration(body.pre_erasure_notice)
    if body.basis == "inactivity" and notice < settings().pre_erasure_notice:
        raise Problem(422, "notice_too_short", "Rule 8 requires at least 48 hours' notice before erasure")
    for o in body.statutory_overrides:
        iso_duration(o.retain)
    with db.tx(caller.tenant_id, caller.actor) as cur:
        pid = purpose_by_code(cur, caller.tenant_id, body.purpose)["purpose_id"] if body.purpose else None
        row = cur.execute(
            """INSERT INTO lifecycle.retention_policies (tenant_id, code, purpose_id, data_categories, basis, duration,
                                                         pre_erasure_notice, action, statutory_overrides)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (caller.tenant_id, body.code, pid, body.data_categories, body.basis, iso_duration(body.duration), notice,
             body.action, json.dumps([o.model_dump() for o in body.statutory_overrides]))).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="retention.policy.create",
                     resource=f"retention_policy:{body.code}", details=body.model_dump())
    return row


class HoldIn(BaseModel):
    reference: str
    reason: str
    principal_ref: str | None = None
    system_code: str | None = None
    data_categories: list[str] | None = None


@router.post("/v1/legal-holds", status_code=201)
def place_hold(body: HoldIn, caller: Caller = Depends(require("lifecycle:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        token = None
        if body.principal_ref:
            p = identity.resolve(cur, caller.tenant_id, body.principal_ref)
            if not p:
                raise Problem(404, "principal_not_found")
            token = p["principal_token"]
        sid = None
        if body.system_code:
            s = cur.execute("SELECT system_id FROM inventory.systems WHERE tenant_id=%s AND code=%s",
                            (caller.tenant_id, body.system_code)).fetchone()
            if not s:
                raise Problem(404, "system_not_found")
            sid = s["system_id"]
        row = cur.execute("""INSERT INTO lifecycle.legal_holds (tenant_id, reference, principal_token, system_id,
                                                               data_categories, reason, placed_by)
                             VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (caller.tenant_id, body.reference, token, sid, body.data_categories, body.reason,
                           caller.actor)).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="legal_hold.place",
                     resource=f"legal_hold:{row['hold_id']}", details={"reference": body.reference})
    return row


@router.get("/v1/legal-holds")
def list_holds(active: bool | None = None, caller: Caller = Depends(require("lifecycle:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        q = ("SELECT hold_id, reference, principal_token, system_id, data_categories, reason, placed_by, placed_at,"
             " released_at, released_by FROM lifecycle.legal_holds")
        if active is True:
            q += " WHERE released_at IS NULL"
        elif active is False:
            q += " WHERE released_at IS NOT NULL"
        return cur.execute(q + " ORDER BY placed_at DESC LIMIT 500").fetchall()


@router.post("/v1/legal-holds/{hold_id}/release")
def release_hold(hold_id: uuid.UUID, caller: Caller = Depends(require("lifecycle:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        h = cur.execute("""UPDATE lifecycle.legal_holds SET released_at=now(), released_by=%s
                           WHERE tenant_id=%s AND hold_id=%s AND released_at IS NULL RETURNING *""",
                        (caller.actor, caller.tenant_id, hold_id)).fetchone()
        if not h:
            raise Problem(404, "hold_not_found")
        # Resume tasks that were excepted only because of this hold.
        tasks = cur.execute("""UPDATE lifecycle.erasure_tasks SET status='queued', exception=NULL, updated_at=now()
                               WHERE tenant_id=%s AND status='excepted' AND exception->>'type'='legal_hold'
                                 AND exception->>'hold_id'=%s RETURNING cascade_id""",
                            (caller.tenant_id, str(hold_id))).fetchall()
        resumed = sorted({str(t["cascade_id"]) for t in tasks})
        for cid in resumed:
            cur.execute("UPDATE lifecycle.erasure_cascades SET status='running' WHERE cascade_id=%s", (cid,))
            dispatch(cur, caller.tenant_id, cid)
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="legal_hold.release",
                     resource=f"legal_hold:{hold_id}", details={"resumed_cascades": resumed})
    return {"hold_id": str(hold_id), "released": True, "resumed_cascades": resumed}


# ============================================================== cascade planning and dispatch
def _holds_for(cur: Cursor, tenant_id, token: str) -> list[dict]:
    return cur.execute("""SELECT * FROM lifecycle.legal_holds WHERE tenant_id=%s AND released_at IS NULL
                          AND (principal_token = %s OR principal_token IS NULL)""", (tenant_id, token)).fetchall()


def _overrides(cur: Cursor, tenant_id) -> list[dict]:
    out: list[dict] = []
    for p in cur.execute("SELECT statutory_overrides FROM lifecycle.retention_policies WHERE tenant_id=%s AND active",
                         (tenant_id,)):
        out.extend(p["statutory_overrides"] or [])
    return out


def create_cascade(cur: Cursor, tenant_id, *, token: str, trigger_type: str, trigger_ref: str | None,
                   purpose_codes: list[str] | None, mode: str, include_processors: bool, actor: str,
                   awaiting_notice: bool = False, deadline: datetime | None = None) -> dict:
    c = cur.execute(
        """INSERT INTO lifecycle.erasure_cascades (tenant_id, principal_token, trigger_type, trigger_ref, purpose_codes, mode,
                                                   include_processors, status, deadline, created_by)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
        (tenant_id, token, trigger_type, trigger_ref, purpose_codes, mode, include_processors,
         "awaiting_notice" if awaiting_notice else "running", deadline, actor)).fetchone()
    _plan(cur, tenant_id, c)
    audit.record(cur, tenant_id, actor_type="service", actor_id=actor, action="erasure.cascade.create",
                 resource=f"erasure_cascade:{c['cascade_id']}",
                 details={"principal_token": token, "trigger": trigger_type, "purposes": purpose_codes})
    if not awaiting_notice:
        dispatch(cur, tenant_id, c["cascade_id"])
    return c


def _plan(cur: Cursor, tenant_id, c: dict) -> None:
    """One task per internal system (assets mapped to the purposes in scope) and per processor."""
    assets = cur.execute("""SELECT DISTINCT a.asset_id, a.system_id, a.data_category, s.processor_id
                             FROM inventory.data_assets a
                             JOIN inventory.asset_purposes ap USING (asset_id)
                             JOIN consent.purposes p ON p.purpose_id = ap.purpose_id
                             JOIN inventory.systems s ON s.system_id = a.system_id
                            WHERE a.tenant_id=%s AND (%s::text[] IS NULL OR p.code = ANY(%s::text[]))""",
                         (tenant_id, c["purpose_codes"], c["purpose_codes"])).fetchall()
    holds = _holds_for(cur, tenant_id, c["principal_token"])
    overrides = _overrides(cur, tenant_id)
    by_system: dict = {}
    for a in assets:
        by_system.setdefault(a["system_id"], []).append(a)
    for system_id, rows in by_system.items():
        cats = {r["data_category"] for r in rows}
        hold = next((h for h in holds if (h["system_id"] in (None, system_id))
                     and (not h["data_categories"] or cats & set(h["data_categories"]))), None)
        ovr = next((o for o in overrides if cats & set(o["categories"])), None)
        action, status, exception = c["mode"], "queued", None
        if hold:
            action, status = "restrict", "excepted"
            exception = {"type": "legal_hold", "hold_id": str(hold["hold_id"]), "ref": hold["reference"]}
        elif ovr:
            action, status = "restrict", "excepted"
            exception = {"type": "statutory_retention", "ref": ovr["law"],
                         "retain_until": (datetime.now(UTC) + iso_duration(ovr["retain"])).date().isoformat(),
                         "categories": sorted(cats & set(ovr["categories"]))}
        cur.execute("""INSERT INTO lifecycle.erasure_tasks (tenant_id, cascade_id, target_type, system_id, asset_ids,
                                                            action, status, exception)
                       VALUES (%s,%s,'system',%s,%s,%s,%s,%s)""",
                    (tenant_id, c["cascade_id"], system_id, [r["asset_id"] for r in rows], action, status,
                     json.dumps(exception) if exception else None))
    if c["include_processors"]:
        asset_ids = [a["asset_id"] for a in assets]
        procs = cur.execute("""SELECT DISTINCT to_processor_id AS pid FROM inventory.lineage_edges
                               WHERE tenant_id=%s AND to_processor_id IS NOT NULL AND from_asset = ANY(%s)
                               UNION SELECT DISTINCT processor_id FROM inventory.systems
                               WHERE tenant_id=%s AND processor_id IS NOT NULL AND system_id = ANY(%s)""",
                            (tenant_id, asset_ids, tenant_id, list(by_system))).fetchall()
        all_cats = {a["data_category"] for a in assets}
        # A hold on the person (not tied to one system) also preserves the copies processors keep for us.
        proc_hold = next((h for h in holds if h["system_id"] is None
                          and (not h["data_categories"] or all_cats & set(h["data_categories"]))), None)
        for p in procs:
            status, exception, action = "queued", None, c["mode"]
            if proc_hold:
                action, status = "restrict", "excepted"
                exception = {"type": "legal_hold", "hold_id": str(proc_hold["hold_id"]), "ref": proc_hold["reference"]}
            cur.execute("""INSERT INTO lifecycle.erasure_tasks (tenant_id, cascade_id, target_type, processor_id, action, status,
                                                                exception)
                           VALUES (%s,%s,'processor',%s,%s,%s,%s)""",
                        (tenant_id, c["cascade_id"], p["pid"], action, status, json.dumps(exception) if exception else None))


def dispatch(cur: Cursor, tenant_id, cascade_id) -> None:
    """Send commands for queued tasks. Systems and processors receive a signed webhook via the outbox."""
    c = cur.execute("SELECT * FROM lifecycle.erasure_cascades WHERE cascade_id=%s", (cascade_id,)).fetchone()
    tasks = cur.execute("""SELECT t.*, s.subscriber_id AS sys_sub, p.subscriber_id AS proc_sub, p.erasure_sla, p.code AS proc_code,
                                  s.code AS sys_code
                           FROM lifecycle.erasure_tasks t
                           LEFT JOIN inventory.systems s ON s.system_id = t.system_id
                           LEFT JOIN vendor.processors p ON p.processor_id = t.processor_id
                           WHERE t.cascade_id=%s AND t.status='queued'""", (cascade_id,)).fetchall()
    for t in tasks:
        sla = t["erasure_sla"] or timedelta(days=7)
        respond_by = datetime.now(UTC) + sla
        target = t["proc_code"] or t["sys_code"]
        events.emit_to(cur, tenant_id, t["proc_sub"] or t["sys_sub"], "erasure.v1", "erasure.requested",
                       f"{cascade_id}:{t['task_id']}",
                       {"cascade_id": str(cascade_id), "task_id": str(t["task_id"]), "target": target,
                        "principal_token": c["principal_token"], "action": t["action"],
                        "purposes": c["purpose_codes"], "asset_ids": [str(a) for a in t["asset_ids"]],
                        "respond_by": respond_by.isoformat(),
                        "callback_url": f"{settings().public_base_url}/v1/erasure/receipts"})
        cur.execute("UPDATE lifecycle.erasure_tasks SET status='sent', respond_by=%s, updated_at=now() WHERE task_id=%s",
                    (respond_by, t["task_id"]))
    _maybe_complete(cur, tenant_id, cascade_id)


def _maybe_complete(cur: Cursor, tenant_id, cascade_id) -> None:
    c = cur.execute("SELECT * FROM lifecycle.erasure_cascades WHERE cascade_id=%s FOR UPDATE", (cascade_id,)).fetchone()
    if c["status"] not in ("running", "on_hold"):
        return
    tasks = cur.execute("SELECT status, exception FROM lifecycle.erasure_tasks WHERE cascade_id=%s", (cascade_id,)).fetchall()
    if any(t["status"] in ("queued", "sent") for t in tasks):
        return
    held = any(t["status"] == "excepted" and (t["exception"] or {}).get("type") == "legal_hold" for t in tasks)
    if held:
        cur.execute("UPDATE lifecycle.erasure_cascades SET status='on_hold' WHERE cascade_id=%s", (cascade_id,))
        return
    clean = all(t["status"] == "done" for t in tasks)
    status = "completed" if clean else "partially_completed"
    cur.execute("UPDATE lifecycle.erasure_cascades SET status=%s, completed_at=now() WHERE cascade_id=%s",
                (status, cascade_id))
    if c["purpose_codes"] is None and clean:
        identity.shred(cur, tenant_id, c["principal_token"])
    audit.record(cur, tenant_id, actor_type="system", actor_id="lifecycle", action="erasure.cascade.complete",
                 resource=f"erasure_cascade:{cascade_id}", details={"status": status})
    if c["trigger_type"] == "dsar" and c["trigger_ref"]:
        from dpdp.modules import rights
        rights.on_cascade_finished(cur, tenant_id, c["trigger_ref"], status, str(cascade_id))


def cascade_view(cur: Cursor, cascade_id) -> dict:
    c = cur.execute("SELECT * FROM lifecycle.erasure_cascades WHERE cascade_id=%s", (cascade_id,)).fetchone()
    if not c:
        raise Problem(404, "cascade_not_found")
    tasks = cur.execute("""SELECT t.task_id, t.target_type, coalesce(p.code, s.code) AS target, t.action, t.status,
                                  t.exception, t.respond_by, t.receipt, cardinality(t.asset_ids) AS assets
                           FROM lifecycle.erasure_tasks t
                           LEFT JOIN inventory.systems s ON s.system_id=t.system_id
                           LEFT JOIN vendor.processors p ON p.processor_id=t.processor_id
                           WHERE t.cascade_id=%s ORDER BY t.target_type, 3""", (cascade_id,)).fetchall()
    return {"cascade_id": str(c["cascade_id"]), "status": c["status"], "principal_token": c["principal_token"],
            "trigger": {"type": c["trigger_type"], "ref": c["trigger_ref"]}, "mode": c["mode"],
            "execute_after": c["execute_after"], "plan": [
                {"task_id": str(t["task_id"]), "target": f"{t['target_type']}:{t['target']}", "assets": t["assets"],
                 "action": t["action"], "status": t["status"], "exception": t["exception"],
                 "respond_by": t["respond_by"], "receipt": t["receipt"]} for t in tasks],
            "legal_holds": [t["exception"] for t in tasks if (t["exception"] or {}).get("type") == "legal_hold"]}


# ============================================================== API
class CascadeScope(BaseModel):
    purposes: list[str] | None = None
    include_processors: bool = True


class CascadeIn(BaseModel):
    principal_ref: str
    trigger: dict = Field(default_factory=lambda: {"type": "manual", "ref": None})
    scope: CascadeScope = CascadeScope()
    mode: Literal["erase", "anonymise"] = "erase"
    pre_erasure_notice: dict = Field(default_factory=lambda: {"required": False})
    dry_run: bool = False
    deadline: datetime | None = None


class _DryRun(Exception):
    def __init__(self, view: dict):
        super().__init__("dry run")
        self.view = view


@router.post("/v1/erasure/cascade", status_code=202)
def start_cascade(body: CascadeIn, caller: Caller = Depends(require("lifecycle:admin", "rights:admin"))):
    try:
        return _start_cascade(body, caller)
    except _DryRun as d:  # the transaction rolled back; nothing persisted
        return {**d.view, "status": "dry_run"}


def _start_cascade(body: CascadeIn, caller: Caller) -> dict:
    with db.tx(caller.tenant_id, caller.actor) as cur:
        p = identity.resolve(cur, caller.tenant_id, body.principal_ref)
        if not p:
            raise Problem(404, "principal_not_found")
        need_notice = bool(body.pre_erasure_notice.get("required"))
        c = create_cascade(cur, caller.tenant_id, token=p["principal_token"],
                           trigger_type=body.trigger.get("type", "manual"), trigger_ref=body.trigger.get("ref"),
                           purpose_codes=body.scope.purposes, mode=body.mode,
                           include_processors=body.scope.include_processors, actor=caller.actor,
                           awaiting_notice=need_notice or body.dry_run, deadline=body.deadline)
        if need_notice and not body.dry_run:
            send_pre_erasure_notice(cur, caller.tenant_id, c, p, purpose_label=", ".join(body.scope.purposes or ["all purposes"]))
        view = cascade_view(cur, c["cascade_id"])
        if body.dry_run:
            raise _DryRun(view)
    return view


@router.get("/v1/erasure/cascades")
def list_cascades(status: str | None = None, limit: int = 200,
                  caller: Caller = Depends(require("lifecycle:admin", "rights:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute(
            """SELECT c.cascade_id, c.created_at, c.trigger_type, c.trigger_ref, c.mode, c.status, c.execute_after,
                      c.deadline, c.completed_at,
                      count(t.task_id) AS total,
                      count(t.task_id) FILTER (WHERE t.status = 'done') AS done,
                      count(t.task_id) FILTER (WHERE t.status IN ('excepted','refused')) AS excepted,
                      count(t.task_id) FILTER (WHERE t.status = 'failed') AS failed
                 FROM lifecycle.erasure_cascades c LEFT JOIN lifecycle.erasure_tasks t USING (cascade_id)
                WHERE (%s::text IS NULL OR c.status = %s)
                GROUP BY c.cascade_id ORDER BY c.created_at DESC LIMIT %s""",
            (status, status, max(1, min(limit, 1000)))).fetchall()


@router.get("/v1/erasure/cascade/{cascade_id}")
def get_cascade(cascade_id: uuid.UUID, caller: Caller = Depends(require("lifecycle:admin", "rights:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cascade_view(cur, cascade_id)


class ReceiptIn(BaseModel):
    task_id: uuid.UUID
    result: Literal["erased", "anonymised", "not_found", "refused"]
    records_affected: int = 0
    systems: list[str] = []
    backup_expiry: str | None = None
    completed_at: datetime
    reason: str | None = None
    attestation: dict = {}


@router.post("/v1/erasure/receipts")
def erasure_receipt(body: ReceiptIn, caller: Caller = Depends(require("erasure:receipt", "lifecycle:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        t = cur.execute("SELECT * FROM lifecycle.erasure_tasks WHERE tenant_id=%s AND task_id=%s FOR UPDATE",
                        (caller.tenant_id, body.task_id)).fetchone()
        if not t:
            raise Problem(404, "task_not_found")
        if t["status"] not in ("sent", "queued"):
            return {"task_id": str(body.task_id), "status": t["status"], "note": "already settled"}
        status = "refused" if body.result == "refused" else "done"
        cur.execute("UPDATE lifecycle.erasure_tasks SET status=%s, receipt=%s, updated_at=now() WHERE task_id=%s",
                    (status, body.model_dump_json(), body.task_id))
        c = cur.execute("SELECT principal_token FROM lifecycle.erasure_cascades WHERE cascade_id=%s",
                        (t["cascade_id"],)).fetchone()
        if status == "done":
            cur.execute("""INSERT INTO lifecycle.erasure_journal (tenant_id, cascade_id, principal_token, system_id, asset_ids)
                           VALUES (%s,%s,%s,%s,%s)""",
                        (caller.tenant_id, t["cascade_id"], c["principal_token"], t["system_id"], t["asset_ids"]))
        if status == "refused" and t["processor_id"]:
            cur.execute("UPDATE vendor.processors SET risk_score = least(100, risk_score + 15) WHERE processor_id=%s",
                        (t["processor_id"],))
        audit.record(cur, caller.tenant_id, actor_type="processor" if t["processor_id"] else "service",
                     actor_id=caller.actor, action=f"erasure.receipt.{body.result}",
                     resource=f"erasure_task:{body.task_id}",
                     outcome="success" if status == "done" else "denied",
                     details={"records_affected": body.records_affected, "reason": body.reason})
        _maybe_complete(cur, caller.tenant_id, t["cascade_id"])
    return {"task_id": str(body.task_id), "status": status}


@router.get("/v1/erasure/journal")
def journal(since: datetime | None = None, system: str | None = None,
            caller: Caller = Depends(require("lifecycle:admin"))):
    """Replayed by every system after a backup restore, before it goes live (scripts/replay_erasures.py)."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT j.cascade_id, j.principal_token, s.code AS system, j.asset_ids, j.executed_at
                              FROM lifecycle.erasure_journal j LEFT JOIN inventory.systems s USING (system_id)
                              WHERE j.tenant_id=%s AND j.executed_at >= %s AND (%s::text IS NULL OR s.code = %s)
                              ORDER BY j.executed_at""",
                           (caller.tenant_id, since or datetime(1970, 1, 1, tzinfo=UTC), system, system)).fetchall()


# ============================================================== inactivity and notices
def send_pre_erasure_notice(cur: Cursor, tenant_id, cascade: dict, principal: dict, purpose_label: str,
                            notice_period: timedelta | None = None) -> None:
    period = notice_period or settings().pre_erasure_notice
    erase_at = datetime.now(UTC) + period
    t = cur.execute("SELECT legal_name, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tenant_id,)).fetchone()
    contact = identity.contact_of(tenant_id, principal)
    channels = [ch for ch in ("email", "mobile") if contact.get(ch)] or ["in_app"]
    for ch in channels:
        notify.queue(cur, tenant_id, principal_token=principal["principal_token"], template="pre_erasure_48h",
                     locale=principal["preferred_locale"], channel="sms" if ch == "mobile" else ch,
                     params={"org": t["legal_name"], "purpose": purpose_label,
                             "erase_at": erase_at.strftime("%d %b %Y %H:%M UTC"),
                             "dpo_email": t["dpo_contact"].get("email", "")},
                     ref_type="erasure_cascade", ref_id=cascade["cascade_id"])
    cur.execute("""UPDATE lifecycle.erasure_cascades SET notice_sent_at=now(), execute_after=%s WHERE cascade_id=%s""",
                (erase_at, cascade["cascade_id"]))
    events.schedule(cur, tenant_id, "erasure.execute", cascade["cascade_id"], erase_at)
    audit.record(cur, tenant_id, actor_type="system", actor_id="lifecycle", action="erasure.pre_notice.sent",
                 resource=f"erasure_cascade:{cascade['cascade_id']}",
                 details={"channels": channels, "erase_at": erase_at.isoformat()})


def sweep_inactivity(cur: Cursor, tenant_id, now: datetime | None = None) -> int:
    """Find principals inactive beyond a policy's duration and start the 48-hour notice."""
    now = now or datetime.now(UTC)
    started = 0
    policies = cur.execute("""SELECT r.*, p.code AS purpose_code FROM lifecycle.retention_policies r
                              LEFT JOIN consent.purposes p USING (purpose_id)
                              WHERE r.tenant_id=%s AND r.active AND r.basis='inactivity'""", (tenant_id,)).fetchall()
    for pol in policies:
        rows = cur.execute(
            """SELECT pr.* FROM identity.principals pr
               WHERE pr.tenant_id=%s AND pr.erased_at IS NULL AND pr.last_activity_at < %s
                 AND (%s::uuid IS NULL OR EXISTS (SELECT 1 FROM consent.consent_state s WHERE s.tenant_id=pr.tenant_id
                        AND s.principal_token=pr.principal_token AND s.purpose_id=%s))
                 AND NOT EXISTS (SELECT 1 FROM lifecycle.erasure_cascades c WHERE c.tenant_id=pr.tenant_id
                        AND c.principal_token=pr.principal_token AND c.trigger_type='retention_policy'
                        AND c.trigger_ref=%s AND c.status IN ('awaiting_notice','running','on_hold'))""",
            (tenant_id, now - pol["duration"], pol["purpose_id"], pol["purpose_id"], pol["code"])).fetchall()
        for pr in rows:
            c = create_cascade(cur, tenant_id, token=pr["principal_token"], trigger_type="retention_policy",
                               trigger_ref=pol["code"], purpose_codes=[pol["purpose_code"]] if pol["purpose_code"] else None,
                               mode="anonymise" if pol["action"] == "anonymise" else "erase",
                               include_processors=True, actor="lifecycle", awaiting_notice=True)
            send_pre_erasure_notice(cur, tenant_id, c, pr, pol["purpose_code"] or "your account",
                                    notice_period=pol["pre_erasure_notice"])
            started += 1
    return started


def fire_erasure_timer(cur: Cursor, tenant_id, cascade_id) -> str:
    c = cur.execute("SELECT * FROM lifecycle.erasure_cascades WHERE cascade_id=%s FOR UPDATE", (cascade_id,)).fetchone()
    if not c or c["status"] != "awaiting_notice":
        return "skipped"
    pr = identity.by_token(cur, tenant_id, c["principal_token"])
    if pr and c["notice_sent_at"] and pr["last_activity_at"] > c["notice_sent_at"]:
        cur.execute("UPDATE lifecycle.erasure_cascades SET status='cancelled' WHERE cascade_id=%s", (cascade_id,))
        return "cancelled_activity"
    cur.execute("UPDATE lifecycle.erasure_cascades SET status='running' WHERE cascade_id=%s", (cascade_id,))
    dispatch(cur, tenant_id, cascade_id)
    return "dispatched"


def cancel_inactivity_erasures(cur: Cursor, tenant_id, token: str, actor: str) -> int:
    rows = cur.execute("""UPDATE lifecycle.erasure_cascades SET status='cancelled'
                          WHERE tenant_id=%s AND principal_token=%s AND status='awaiting_notice'
                            AND trigger_type='retention_policy' RETURNING cascade_id""", (tenant_id, token)).fetchall()
    for r in rows:
        events.cancel(cur, tenant_id, "erasure.execute", r["cascade_id"])
        audit.record(cur, tenant_id, actor_type="principal", actor_id=actor, action="erasure.cancelled_by_activity",
                     resource=f"erasure_cascade:{r['cascade_id']}")
    return len(rows)


def on_consent_withdrawn(cur: Cursor, tenant_id, token: str, purpose: dict, actor: str) -> None:
    """Section 8(7)(a): once consent is withdrawn, erase data held only for that purpose."""
    pol = cur.execute("""SELECT * FROM lifecycle.retention_policies WHERE tenant_id=%s AND active
                         AND basis='consent_withdrawn' AND purpose_id=%s""", (tenant_id, purpose["purpose_id"])).fetchone()
    if pol:
        create_cascade(cur, tenant_id, token=token, trigger_type="consent_withdrawn", trigger_ref=pol["code"],
                       purpose_codes=[purpose["code"]], mode="anonymise" if pol["action"] == "anonymise" else "erase",
                       include_processors=True, actor=actor)


def overdue_tasks(cur: Cursor, tenant_id) -> int:
    """Processor or system did not return a receipt in time: mark failed and raise risk."""
    rows = cur.execute("""UPDATE lifecycle.erasure_tasks SET status='failed', updated_at=now()
                          WHERE tenant_id=%s AND status='sent' AND respond_by < now()
                          RETURNING task_id, processor_id, cascade_id""", (tenant_id,)).fetchall()
    for r in rows:
        if r["processor_id"]:
            cur.execute("UPDATE vendor.processors SET risk_score = least(100, risk_score + 10) WHERE processor_id=%s",
                        (r["processor_id"],))
        audit.record(cur, tenant_id, actor_type="system", actor_id="lifecycle", action="erasure.task.overdue",
                     resource=f"erasure_task:{r['task_id']}", outcome="error")
        _maybe_complete(cur, tenant_id, r["cascade_id"])
    return len(rows)
