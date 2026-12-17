"""Cyber security duties in India next to DPDP.

* CERT-In Directions (28 April 2022, IT Act s.70B(6)): a point of contact, cyber incidents reported within 6 hours
  of noticing them, ICT logs kept for a rolling 180 days, clocks synchronised to NIC/NPL NTP servers.
* Protected systems (IT Act s.70, Protected System Rules 2018): the ISSC and CISO, the protected-system register
  with the Government notification for each, documented authorised personnel reviewed yearly, and evidence of each
  recurring control (V/T/R analysis, validation every two years, audits, crisis plan) with what is due next.

These packs are turned on like any law (PUT /v1/admin/regimes with "cert_in" and/or "it_act_70"). Incidents in the
breach module then get a 6-hour CERT-In duty and, when they touch a protected system, an NCIIPC duty.
"""
from __future__ import annotations

import socket
import struct
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp import regimes
from dpdp.core import audit, db
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem

router = APIRouter(prefix="/v1/security", tags=["security"])
SECURITY_PACKS = ("cert_in", "it_act_70")
READ = require("security:admin", "breach:admin", "audit:read")
WRITE = require("security:admin")


def _enabled(cur: Cursor, tid) -> list[str]:
    return [c for c in regimes.for_tenant(cur, tid) if not regimes.is_privacy(c)]


def _months(n: int) -> timedelta:
    return timedelta(days=round(n * 30.44))


# ------------------------------------------------------------------ contacts
class ContactIn(BaseModel):
    role: Literal["cert_in_poc", "issc_chair", "it_head", "ciso", "financial_advisor", "nciipc_rep", "issc_member"]
    name: str = Field(min_length=2)
    designation: str | None = None
    email: str | None = None
    phone: str | None = None


@router.get("/contacts")
def list_contacts(caller: Caller = Depends(READ)):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT contact_id, role, name, designation, email, phone, appointed_at FROM security.contacts
                              WHERE tenant_id=%s AND ended_at IS NULL ORDER BY role""", (caller.tenant_id,)).fetchall()


@router.post("/contacts", status_code=201)
def set_contact(body: ContactIn, caller: Caller = Depends(WRITE)):
    """Appointing someone to a role ends the previous holder's term (kept for the record)."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        if body.role != "issc_member":
            cur.execute("UPDATE security.contacts SET ended_at=now() WHERE tenant_id=%s AND role=%s AND ended_at IS NULL",
                        (tid, body.role))
        row = cur.execute("""INSERT INTO security.contacts (tenant_id, role, name, designation, email, phone, created_by)
                             VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (tid, body.role if body.role != "issc_member" else f"issc_member:{uuid.uuid4().hex[:8]}",
                           body.name, body.designation, body.email, body.phone, caller.actor)).fetchone()
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="security.contact.appoint",
                     resource=f"security_contact:{body.role}", details={"name": body.name, "designation": body.designation})
    return row


# ------------------------------------------------------------------ protected systems
class SystemIn(BaseModel):
    code: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    name: str
    notification_ref: str = Field(min_length=5, description="Gazette notification under s.70(1) declaring it protected")
    declared_on: date | None = None
    sector: str | None = None
    description: str | None = None


@router.post("/protected-systems", status_code=201)
def add_system(body: SystemIn, caller: Caller = Depends(WRITE)):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        row = cur.execute("""INSERT INTO security.protected_systems (tenant_id, code, name, notification_ref, declared_on,
                                                                     sector, description)
                             VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant_id, code) DO NOTHING RETURNING *""",
                          (tid, body.code, body.name, body.notification_ref, body.declared_on, body.sector,
                           body.description)).fetchone()
        if not row:
            raise Problem(409, "system_exists", body.code)
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="security.protected_system.add",
                     resource=f"protected_system:{body.code}", details={"notification_ref": body.notification_ref})
    return row


@router.get("/protected-systems")
def list_systems(caller: Caller = Depends(READ)):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT s.*, (SELECT count(*) FROM security.authorised_personnel p WHERE p.system_id=s.system_id
                                          AND p.revoked_at IS NULL) AS authorised
                              FROM security.protected_systems s WHERE s.tenant_id=%s AND s.active ORDER BY s.code""",
                           (caller.tenant_id,)).fetchall()


def _system(cur: Cursor, tid, code: str) -> dict:
    s = cur.execute("SELECT * FROM security.protected_systems WHERE tenant_id=%s AND code=%s AND active",
                    (tid, code)).fetchone()
    if not s:
        raise Problem(404, "protected_system_not_found", code)
    return s


def protected_codes(cur: Cursor, tid, codes: list[str]) -> list[str]:
    for c in codes:
        _system(cur, tid, c)
    return codes


class GrantIn(BaseModel):
    person: str = Field(min_length=2)
    role: str
    access_level: str = Field(description="e.g. read-only console, administrator, physical access")


@router.post("/protected-systems/{code}/personnel", status_code=201)
def grant(code: str, body: GrantIn, caller: Caller = Depends(WRITE)):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = _system(cur, tid, code)
        row = cur.execute("""INSERT INTO security.authorised_personnel (tenant_id, system_id, person, role, access_level,
                                                                        granted_by)
                             VALUES (%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (tid, s["system_id"], body.person, body.role, body.access_level, caller.actor)).fetchone()
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="security.access.grant",
                     resource=f"protected_system:{code}", details={"person": body.person, "access_level": body.access_level})
    return row


@router.get("/protected-systems/{code}/personnel")
def personnel(code: str, include_revoked: bool = False, caller: Caller = Depends(READ)):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = _system(cur, tid, code)
        rows = cur.execute(f"""SELECT * FROM security.authorised_personnel WHERE system_id=%s
                               {'' if include_revoked else 'AND revoked_at IS NULL'} ORDER BY person""",  # nosec B608
                           (s["system_id"],)).fetchall()
    due = datetime.now(UTC) - _months(12)
    return [{**r, "review_overdue": r["revoked_at"] is None and r["last_reviewed_at"] < due} for r in rows]


@router.post("/protected-systems/{code}/personnel/{grant_id}/revoke")
def revoke(code: str, grant_id: uuid.UUID, caller: Caller = Depends(WRITE)):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = _system(cur, tid, code)
        n = cur.execute("""UPDATE security.authorised_personnel SET revoked_at=now(), revoked_by=%s
                           WHERE grant_id=%s AND system_id=%s AND revoked_at IS NULL""",
                        (caller.actor, grant_id, s["system_id"])).rowcount
        if not n:
            raise Problem(404, "grant_not_found")
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="security.access.revoke",
                     resource=f"protected_system:{code}", details={"grant_id": str(grant_id)})
    return {"revoked": True}


class ReviewIn(BaseModel):
    keep: list[uuid.UUID] = Field(description="grants confirmed as still needed")
    revoke: list[uuid.UUID] = []
    summary: str = Field(min_length=5)


@router.post("/protected-systems/{code}/personnel-review")
def review(code: str, body: ReviewIn, caller: Caller = Depends(WRITE)):
    """The yearly review of who may access the system (Rule 3(3)(d)). Every active grant must be kept or revoked."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = _system(cur, tid, code)
        active = {r["grant_id"] for r in cur.execute("""SELECT grant_id FROM security.authorised_personnel
                                                        WHERE system_id=%s AND revoked_at IS NULL""", (s["system_id"],))}
        decided = set(body.keep) | set(body.revoke)
        if active - decided:
            raise Problem(422, "review_incomplete", "decide on every active grant",
                          undecided=sorted(str(g) for g in active - decided))
        cur.execute("UPDATE security.authorised_personnel SET last_reviewed_at=now() WHERE grant_id = ANY(%s)",
                    (list(body.keep),))
        cur.execute("""UPDATE security.authorised_personnel SET revoked_at=now(), revoked_by=%s
                       WHERE grant_id = ANY(%s) AND revoked_at IS NULL""", (caller.actor, list(body.revoke)))
        _record(cur, tid, "it_act_70", "personnel_review", s["system_id"], datetime.now(UTC), body.summary, "ok", None, None,
                {"kept": len(body.keep), "revoked": len(body.revoke)}, caller.actor)
    return {"kept": len(body.keep), "revoked": len(body.revoke)}


# ------------------------------------------------------------------ control evidence
def _activity_regime(activity: str) -> str | None:
    for code in SECURITY_PACKS:
        if any(c["activity"] == activity for c in regimes.get(code).get("controls", [])):
            return code
    return None


def _record(cur: Cursor, tid, regime: str, activity: str, system_id, performed_at: datetime, summary: str, outcome: str,
            evidence_ref: str | None, evidence_sha256: str | None, details: dict, actor: str) -> dict:
    import json
    row = cur.execute("""INSERT INTO security.activities (tenant_id, regime, activity, system_id, performed_at, summary,
                                                          outcome, evidence_ref, evidence_sha256, details, recorded_by)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                      (tid, regime, activity, system_id, performed_at, summary, outcome, evidence_ref, evidence_sha256,
                       json.dumps(details), actor)).fetchone()
    audit.record(cur, tid, actor_type="user" if actor != "worker" else "system", actor_id=actor,
                 action=f"security.{activity}", resource=f"security_activity:{row['activity_id']}",
                 outcome="success" if outcome == "ok" else "error",
                 details={"regime": regime, "outcome": outcome, "evidence_sha256": evidence_sha256})
    return row


class ActivityIn(BaseModel):
    activity: str
    system_code: str | None = None
    performed_at: datetime
    summary: str = Field(min_length=5)
    outcome: Literal["ok", "issues_found", "failed"] = "ok"
    evidence_ref: str | None = Field(None, description="where the report lives, e.g. DMS id")
    evidence_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    details: dict = {}


@router.post("/activities", status_code=201)
def record_activity(body: ActivityIn, caller: Caller = Depends(WRITE)):
    regime = _activity_regime(body.activity)
    if not regime:
        raise Problem(422, "unknown_activity", body.activity)
    if body.performed_at > datetime.now(UTC) + timedelta(minutes=5):
        raise Problem(422, "future_date")
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        sid = _system(cur, tid, body.system_code)["system_id"] if body.system_code else None
        return _record(cur, tid, regime, body.activity, sid, body.performed_at, body.summary, body.outcome,
                       body.evidence_ref, body.evidence_sha256, body.details, caller.actor)


@router.get("/activities")
def list_activities(activity: str | None = None, caller: Caller = Depends(READ)):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        q = """SELECT a.*, s.code AS system_code FROM security.activities a
               LEFT JOIN security.protected_systems s ON s.system_id = a.system_id WHERE a.tenant_id=%s"""
        params: list = [caller.tenant_id]
        if activity:
            q += " AND a.activity=%s"
            params.append(activity)
        return cur.execute(q + " ORDER BY a.performed_at DESC LIMIT 500", params).fetchall()


def _status(last: datetime | None, every: int | None, now: datetime) -> tuple[str, datetime | None]:
    if last is None:
        return "missing", None
    if not every:
        return "ok", None
    due = last + _months(every)
    soon = min(timedelta(days=30), _months(every) / 4)
    return ("overdue" if due < now else "due_soon" if due < now + soon else "ok"), due


@router.get("/compliance")
def compliance(caller: Caller = Depends(READ)):
    """What each enabled security pack needs, what is on record, and what is due or overdue."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return compliance_data(cur, caller.tenant_id)


def compliance_data(cur: Cursor, tid) -> dict:
    now = datetime.now(UTC)
    if True:
        enabled = _enabled(cur, tid)
        contacts = {r["role"]: r for r in cur.execute("""SELECT role, name, designation, appointed_at FROM security.contacts
                                                         WHERE tenant_id=%s AND ended_at IS NULL""", (tid,))}
        systems = cur.execute("SELECT system_id, code, name FROM security.protected_systems WHERE tenant_id=%s AND active",
                              (tid,)).fetchall()
        last = {(r["activity"], r["system_id"]): r["at"] for r in cur.execute(
            """SELECT activity, system_id, max(performed_at) AS at FROM security.activities WHERE tenant_id=%s
               AND outcome <> 'failed' GROUP BY activity, system_id""", (tid,))}
        overdue_people = cur.execute("""SELECT count(*) AS n FROM security.authorised_personnel WHERE tenant_id=%s
                                        AND revoked_at IS NULL AND last_reviewed_at < %s""",
                                     (tid, now - _months(12))).fetchone()["n"]
    out = []
    for code in enabled:
        p = regimes.get(code)
        controls = []
        for c in p.get("controls", []):
            targets = [(s["system_id"], s["code"]) for s in systems] if c.get("per_system") else [(None, None)]
            for sid, scode in targets:
                st, due = _status(last.get((c["activity"], sid)), c.get("every_months"), now)
                controls.append({"id": c["id"], "label": c["label"], "ref": c["ref"], "activity": c["activity"],
                                 "system": scode, "periodicity": c.get("periodicity"), "every_months": c.get("every_months"),
                                 "last_done": last.get((c["activity"], sid)), "next_due": due, "status": st})
        roles = [{"role": r["role"], "label": r["label"], "ref": r["ref"], "holder": contacts.get(r["role"])}
                 for r in p.get("contacts", [])]
        out.append({"regime": code, "name": p["name"], "regulator": p["regulator"], "reviewed": p["reviewed"],
                    "contacts": roles, "controls": controls,
                    "gaps": sum(1 for r in roles if not r["holder"]) + sum(1 for c in controls if c["status"] in
                                                                          ("missing", "overdue"))})
    res: dict = {"packs": out, "enabled": enabled}
    if "it_act_70" in enabled:
        res["protected_systems"] = len(systems)
        res["personnel_reviews_overdue"] = overdue_people
    if "cert_in" in enabled:
        res["log_retention_days"] = regimes.log_retention_days(enabled)
    return res


# ------------------------------------------------------------------ NTP
def sntp_offset(host: str, timeout: float = 2.0) -> float:
    """Clock offset against an NTP server in seconds (positive: our clock is behind). Plain SNTP, RFC 4330."""
    packet = b"\x23" + 47 * b"\0"  # LI=0, VN=4, Mode=3 (client)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = datetime.now(UTC).timestamp()
        s.sendto(packet, (host, 123))
        data, _ = s.recvfrom(48)
        t3 = datetime.now(UTC).timestamp()
    if len(data) < 48:
        raise ValueError("short NTP reply")
    secs, frac = struct.unpack("!II", data[40:48])  # transmit timestamp
    server = secs - 2208988800 + frac / 2**32
    return server - (t0 + t3) / 2


def ntp_check(cur: Cursor, tid, servers: list[str], actor: str = "worker") -> dict:
    results, worst = {}, 0.0
    for h in servers:
        try:
            off = sntp_offset(h)
            results[h] = round(off, 4)
            worst = max(worst, abs(off))
        except (OSError, ValueError) as e:
            results[h] = f"unreachable: {e.__class__.__name__}"
    reached = [v for v in results.values() if isinstance(v, float)]
    outcome = "failed" if not reached else ("issues_found" if worst > 1.0 else "ok")
    summary = (f"Clock offset {worst:.3f}s against {len(reached)} of {len(servers)} servers" if reached
               else "No NTP server reachable")
    return _record(cur, tid, "cert_in", "ntp_check", None, datetime.now(UTC), summary, outcome, None, None,
                   {"servers": results}, actor)


@router.post("/ntp-check")
def run_ntp_check(caller: Caller = Depends(WRITE)):
    """Check this platform's clock against DPDP_NTP_SERVERS (default: the NIC and NPL servers CERT-In names)."""
    from dpdp.config import settings
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return ntp_check(cur, caller.tenant_id, settings().ntp_servers, caller.actor)


# ------------------------------------------------------------------ CERT-In incident facts
def cert_in_facts(cur: Cursor, tid, inc: dict) -> dict:
    poc = cur.execute("""SELECT name, designation, email, phone FROM security.contacts WHERE tenant_id=%s
                         AND role='cert_in_poc' AND ended_at IS NULL""", (tid,)).fetchone()
    t = cur.execute("SELECT legal_name FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
    return {"organisation": t["legal_name"], "point_of_contact": poc,
            "incident_type": inc["cyber_category"], "occurred_from": inc["occurred_from"], "occurred_to": inc["occurred_to"],
            "detected_at": inc["detected_at"], "noticed_at": inc["aware_at"],
            "report_due_at": inc["aware_at"] + timedelta(hours=6),
            "affected_systems": inc["locations"], "protected_systems": inc["protected_system_codes"],
            "description": inc["title"], "severity": inc["severity"], "data_categories": inc["data_categories"],
            "actions_taken": inc["mitigation"], "root_cause": inc["root_cause"],
            "note": "Facts gathered for the report. Submit them in the format currently published on cert-in.org.in; "
                    "send what is known within 6 hours and the rest later."}
