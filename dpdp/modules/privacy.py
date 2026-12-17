"""Global privacy laws: which laws apply, and the opt-out rights some of them add.

* GET /v1/regimes lists the rule packs (DPDP, GDPR, UK GDPR, CCPA/CPRA) with their deadlines, breach duties and
  notice checklists; PUT /v1/admin/regimes chooses which apply to this organisation.
* Opt-outs: CCPA "Do Not Sell or Share" (including the Global Privacy Control browser signal, Regs 7025),
  "Limit the Use of My Sensitive Personal Information", and GDPR objections to legitimate-interests processing.
  The consent decision point honours them at once; downstream systems are told through the privacy.v1 webhook topic
  so they can stop within the legal window (CCPA: 15 business days, Regs 7026(f)).
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp import regimes
from dpdp.core import audit, db, events, notify
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import identity

router = APIRouter(tags=["privacy"])

OptOutKind = Literal["sale_share", "sensitive", "objection"]
_RIGHT_FOR_KIND = {"sale_share": "opt_out", "sensitive": "limit_sensitive"}
_CHOICE_TEXT = {"sale_share": "do not sell or share my personal information",
                "sensitive": "limit the use of my sensitive personal information",
                "objection": "stop processing based on legitimate interests"}


# ------------------------------------------------------------------ rule packs
def _summary(p: dict) -> dict:
    return {"code": p["code"], "name": p["name"], "jurisdiction": p.get("jurisdiction"), "reviewed": p["reviewed"],
            "regulator": p["regulator"], "kind": p.get("kind", "privacy")}


@router.get("/v1/regimes")
def list_regimes(caller: Caller = Depends(require("admin", "consent:admin", "rights:admin", "breach:admin", "audit:read"))):
    return [_summary(p) for p in regimes.packs().values()]


@router.get("/v1/regimes/{code}")
def get_regime(code: str, caller: Caller = Depends(require("admin", "consent:admin", "rights:admin", "breach:admin",
                                                           "audit:read"))):
    return regimes.get(code)


@router.get("/v1/admin/regimes")
def tenant_regimes(caller: Caller = Depends(require("admin", "audit:read", "consent:admin", "rights:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        codes = regimes.for_tenant(cur, caller.tenant_id)
    return {"regimes": codes, "default": regimes.primary(codes), "available": list(regimes.packs())}


class RegimesIn(BaseModel):
    regimes: list[str] = Field(min_length=1, max_length=10, description="first one is the default for new requests")


@router.put("/v1/admin/regimes")
def set_regimes(body: RegimesIn, caller: Caller = Depends(require("admin"))):
    codes = list(dict.fromkeys(body.regimes))
    for c in codes:
        regimes.get(c)
    if not any(regimes.is_privacy(c) for c in codes):
        raise Problem(422, "privacy_law_required", "keep at least one privacy law (e.g. dpdp) for rights requests")
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        in_use = cur.execute("""SELECT DISTINCT lawful_basis FROM consent.purposes WHERE tenant_id=%s AND active""",
                             (tid,)).fetchall()
        orphaned = {r["lawful_basis"] for r in in_use} - regimes.allowed_bases(codes)
        if orphaned:
            raise Problem(409, "basis_in_use", "active purposes rely on a legal basis none of these laws has",
                          bases=sorted(orphaned))
        before = regimes.for_tenant(cur, tid)
        cur.execute("UPDATE core.tenants SET regimes=%s WHERE tenant_id=%s", (codes, tid))
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="tenant.regimes.update",
                     resource="tenant:regimes", details={"before": before, "after": codes})
    regimes.forget_tenant(tid)
    return {"regimes": codes, "default": regimes.primary(codes)}


# ------------------------------------------------------------------ opt-outs
def active_opt_outs(cur: Cursor, tid, token: str) -> list[dict]:
    return cur.execute("""SELECT kind, purpose_code, regime, source, created_at, comply_by FROM consent.opt_outs
                          WHERE tenant_id=%s AND principal_token=%s AND revoked_at IS NULL ORDER BY created_at""",
                       (tid, token)).fetchall()


def opted_out(cur: Cursor, tid, token: str, kind: str, purpose_code: str | None = None) -> dict | None:
    return cur.execute("""SELECT source, created_at FROM consent.opt_outs WHERE tenant_id=%s AND principal_token=%s
                          AND kind=%s AND revoked_at IS NULL AND (purpose_code IS NULL OR purpose_code=%s) LIMIT 1""",
                       (tid, token, kind, purpose_code)).fetchone()


def record_opt_out(cur: Cursor, tid, token: str, kind: str, *, regime: str, source: str, actor: str,
                   purpose_code: str | None = None, notify_principal: bool = True) -> dict:
    """Idempotent: a second opt-out of the same kind returns the existing one."""
    existing = cur.execute("""SELECT * FROM consent.opt_outs WHERE tenant_id=%s AND principal_token=%s AND kind=%s
                              AND coalesce(purpose_code,'')=coalesce(%s,'') AND revoked_at IS NULL""",
                           (tid, token, kind, purpose_code)).fetchone()
    if existing:
        return {**existing, "new": False}
    now = datetime.now(UTC)
    comply_by = None
    right = _RIGHT_FOR_KIND.get(kind)
    if right and right in regimes.get(regime)["rights"]:
        comply_by = regimes.request_due(regime, right, now)
    row = cur.execute("""INSERT INTO consent.opt_outs (tenant_id, principal_token, kind, purpose_code, regime, source, comply_by)
                         VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING *""",
                      (tid, token, kind, purpose_code, regime, source, comply_by)).fetchone()
    if not row:  # a concurrent request won the race
        return {**opted_out(cur, tid, token, kind, purpose_code), "new": False}  # type: ignore[arg-type]
    events.emit(cur, tid, "privacy.v1", "privacy.opt_out", token,
                {"principal_token": token, "kind": kind, "purpose": purpose_code, "regime": regime, "source": source,
                 "comply_by": comply_by.isoformat() if comply_by else None})
    audit.record(cur, tid, actor_type="principal" if source in ("gpc", "portal") else "service", actor_id=actor,
                 action=f"privacy.opt_out.{kind}", resource=f"principal:{token}", purpose_code=purpose_code,
                 details={"source": source, "regime": regime})
    if notify_principal and source != "gpc":
        notify.queue(cur, tid, principal_token=token, template="opt_out_confirmed", locale="en-IN", channel="email",
                     params={"choice": _CHOICE_TEXT[kind], "comply_by": (comply_by or now).strftime("%d %b %Y")},
                     ref_type="opt_out", ref_id=row["opt_out_id"])
    return {**row, "new": True}


def revoke_opt_out(cur: Cursor, tid, token: str, kind: str, *, source: str, actor: str,
                   purpose_code: str | None = None) -> int:
    n = cur.execute("""UPDATE consent.opt_outs SET revoked_at=now(), revoked_source=%s WHERE tenant_id=%s
                       AND principal_token=%s AND kind=%s AND coalesce(purpose_code,'')=coalesce(%s,'')
                       AND revoked_at IS NULL""", (source, tid, token, kind, purpose_code)).rowcount
    if n:
        events.emit(cur, tid, "privacy.v1", "privacy.opt_in", token,
                    {"principal_token": token, "kind": kind, "purpose": purpose_code, "source": source})
        audit.record(cur, tid, actor_type="principal" if source == "portal" else "service", actor_id=actor,
                     action=f"privacy.opt_in.{kind}", resource=f"principal:{token}", purpose_code=purpose_code)
    return n


def _regime_for(cur: Cursor, tid, kind: str) -> str:
    codes = regimes.for_tenant(cur, tid)
    right = _RIGHT_FOR_KIND.get(kind, "objection")
    for c in codes:
        if right in regimes.get(c)["rights"]:
            return c
    raise Problem(422, "right_not_enabled", f"no enabled law gives the {right} right")


class OptOutIn(BaseModel):
    principal_ref: str = Field(min_length=1, max_length=256)
    kind: OptOutKind = "sale_share"
    purpose: str | None = Field(None, description="objection to one purpose; omit for all")
    source: Literal["api", "gpc"] = Field("api", description="gpc when your site received Sec-GPC: 1")


@router.post("/v1/privacy/opt-outs", status_code=201)
def create_opt_out(body: OptOutIn, caller: Caller = Depends(require("consent:write", "consent:admin", "rights:write"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        regime = _regime_for(cur, tid, body.kind)
        p = identity.get_or_create(cur, tid, body.principal_ref)  # an opt-out must stick even before we hold other data
        row = record_opt_out(cur, tid, p["principal_token"], body.kind, regime=regime, source=body.source,
                             actor=caller.actor, purpose_code=body.purpose)
    return {"principal_token": p["principal_token"], "kind": body.kind, "purpose": body.purpose, "regime": regime,
            "source": row["source"], "since": row["created_at"], "comply_by": row["comply_by"], "new": row["new"]}


@router.get("/v1/privacy/opt-outs")
def opt_out_status(principal_ref: str,
                   caller: Caller = Depends(require("consent:verify", "consent:admin", "rights:admin", "audit:read"))):
    """Opt-out status, so a site can show 'Opt-Out Request Honored' (Regs 7025(c)(6))."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        p = identity.resolve(cur, tid, principal_ref)
        rows = active_opt_outs(cur, tid, p["principal_token"]) if p else []
    return {"opted_out": rows, "sale_share": any(r["kind"] == "sale_share" for r in rows),
            "sensitive": any(r["kind"] == "sensitive" for r in rows)}


class OptInIn(BaseModel):
    principal_ref: str = Field(min_length=1, max_length=256)
    kind: OptOutKind
    purpose: str | None = None


@router.post("/v1/privacy/opt-outs/revoke")
def revoke(body: OptInIn, caller: Caller = Depends(require("consent:write", "consent:admin"))):
    """The consumer chose to opt back in (their own, separate action; never inferred)."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        p = identity.resolve(cur, tid, body.principal_ref)
        n = revoke_opt_out(cur, tid, p["principal_token"], body.kind, source="api", actor=caller.actor,
                           purpose_code=body.purpose) if p else 0
    if not n:
        raise Problem(404, "opt_out_not_found")
    return {"revoked": n}
