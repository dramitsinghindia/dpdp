"""Tenant bootstrap, API clients and event subscribers."""
from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from dpdp.core import audit, auth, crypto, db, net
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem

router = APIRouter(tags=["admin"])

ALL_SCOPES = ["consent:write", "consent:verify", "consent:admin", "consent:ack", "rights:write", "rights:admin",
              "breach:report", "breach:admin", "breach:approve", "lifecycle:admin", "erasure:receipt", "vendor:admin",
              "vendor:attest", "inventory:admin", "inventory:scan", "governance:admin", "governance:approve", "security:admin", "audit:read",
              "admin"]


def create_tenant(owner_cur, *, slug: str, legal_name: str, dpo_contact: dict, is_sdf: bool = False) -> tuple[dict, str]:
    """Bootstrap is the only operation that runs with the owner role (scripts/bootstrap.py)."""
    t = owner_cur.execute("""INSERT INTO core.tenants (slug, legal_name, dpo_contact, is_sdf) VALUES (%s,%s,%s,%s)
                             RETURNING tenant_id, slug""",
                          (slug, legal_name, crypto.canonical_json(dpo_contact).decode(), is_sdf)).fetchone()
    key = f"dpdp_{secrets.token_urlsafe(32)}"
    owner_cur.execute("SELECT set_config('app.tenant_id', %s, true)", (str(t["tenant_id"]),))  # FORCE RLS on api_clients
    owner_cur.execute("""INSERT INTO core.api_clients (tenant_id, name, key_hash, scopes) VALUES (%s,'bootstrap-admin',%s,%s)""",
                      (t["tenant_id"], crypto.hash_api_key(key), ["admin"]))
    return t, key


class ClientIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    scopes: list[str] = Field(min_length=1)
    expires_in_days: int | None = Field(365, ge=1, le=3650, description="null for a key that never expires (not advised)")


def _issue(cur, tenant_id, name: str, scopes: list[str], expires_at, rotated_from=None) -> tuple[dict, str]:
    key = f"dpdp_{secrets.token_urlsafe(32)}"
    row = cur.execute("""INSERT INTO core.api_clients (tenant_id, name, key_hash, scopes, expires_at, rotated_from)
                         VALUES (%s,%s,%s,%s,%s,%s) RETURNING client_id, expires_at""",
                      (tenant_id, name, crypto.hash_api_key(key), scopes, expires_at, rotated_from)).fetchone()
    return row, key


@router.post("/v1/admin/api-clients", status_code=201)
def create_client(body: ClientIn, caller: Caller = Depends(require("admin"))):
    bad = [s for s in body.scopes if s not in ALL_SCOPES]
    if bad:
        raise Problem(422, "unknown_scopes", str(bad))
    expires = datetime.now(UTC) + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    with db.tx(caller.tenant_id, caller.actor) as cur:
        row, key = _issue(cur, caller.tenant_id, body.name, body.scopes, expires)
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="api_client.create",
                     resource=f"api_client:{row['client_id']}",
                     details={"name": body.name, "scopes": body.scopes, "expires_at": expires})
    return {"client_id": row["client_id"], "api_key": key, "expires_at": row["expires_at"],
            "note": "shown once; store it in your secret manager"}


@router.get("/v1/admin/api-clients")
def list_clients(caller: Caller = Depends(require("admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT client_id, name, scopes, created_at, expires_at, last_used_at, revoked_at, revoked_by,
                                     rotated_from,
                                     CASE WHEN revoked_at IS NOT NULL OR NOT active THEN 'revoked'
                                          WHEN expires_at IS NOT NULL AND expires_at <= now() THEN 'expired'
                                          WHEN expires_at IS NOT NULL AND expires_at <= now() + interval '30 days'
                                            THEN 'expiring' ELSE 'active' END AS state
                                FROM core.api_clients ORDER BY created_at DESC""").fetchall()


def _client(cur, client_id) -> dict:
    c = cur.execute("SELECT * FROM core.api_clients WHERE client_id=%s FOR UPDATE", (client_id,)).fetchone()
    if not c:
        raise Problem(404, "client_not_found")
    if c["revoked_at"] or not c["active"]:
        raise Problem(409, "already_revoked")
    return c


@router.post("/v1/admin/api-clients/{client_id}/revoke")
def revoke_client(client_id: uuid.UUID, caller: Caller = Depends(require("admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        c = _client(cur, client_id)
        if "admin" in c["scopes"]:
            others = cur.execute("""SELECT count(*) AS n FROM core.api_clients WHERE 'admin' = ANY(scopes) AND active
                                    AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
                                    AND client_id <> %s""", (client_id,)).fetchone()["n"]
            if not others and caller.kind != "staff":
                raise Problem(409, "last_admin_key", "create another admin key (or sign in with SSO) before revoking this one")
        cur.execute("UPDATE core.api_clients SET revoked_at=now(), revoked_by=%s WHERE client_id=%s",
                    (caller.actor, client_id))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="api_client.revoke",
                     resource=f"api_client:{client_id}", details={"name": c["name"]})
    auth.forget_key(bytes(c["key_hash"]))
    return {"client_id": client_id, "status": "revoked"}


class RotateIn(BaseModel):
    grace_hours: int = Field(24, ge=0, le=720, description="how long the old key keeps working")
    expires_in_days: int | None = Field(365, ge=1, le=3650)


@router.post("/v1/admin/api-clients/{client_id}/rotate", status_code=201)
def rotate_client(client_id: uuid.UUID, body: RotateIn | None = None, caller: Caller = Depends(require("admin"))):
    """Issue a replacement key with the same scopes; the old key stops working after the grace period."""
    body = body or RotateIn()
    now = datetime.now(UTC)
    with db.tx(caller.tenant_id, caller.actor) as cur:
        c = _client(cur, client_id)
        row, key = _issue(cur, caller.tenant_id, c["name"], c["scopes"],
                          now + timedelta(days=body.expires_in_days) if body.expires_in_days else None, client_id)
        old_until = now + timedelta(hours=body.grace_hours)
        if c["expires_at"] is None or c["expires_at"] > old_until:
            cur.execute("UPDATE core.api_clients SET expires_at=%s WHERE client_id=%s", (old_until, client_id))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="api_client.rotate",
                     resource=f"api_client:{client_id}",
                     details={"new_client_id": str(row["client_id"]), "old_key_valid_until": old_until})
    auth.forget_key(bytes(c["key_hash"]))
    return {"client_id": row["client_id"], "api_key": key, "expires_at": row["expires_at"],
            "old_key_valid_until": old_until, "note": "shown once; store it in your secret manager"}


class SubscriberIn(BaseModel):
    code: str
    kind: Literal["internal_app", "processor", "consent_manager"]
    webhook_url: str | None = None
    topics: list[str]
    halt_ack_sla_minutes: int = 15


@router.post("/v1/admin/subscribers", status_code=201)
def create_subscriber(body: SubscriberIn, caller: Caller = Depends(require("admin"))):
    if body.webhook_url:
        net.check_url(body.webhook_url, enforce_allowlist=True)
    secret = secrets.token_bytes(32)
    with db.tx(caller.tenant_id, caller.actor) as cur:
        row = cur.execute("""INSERT INTO core.subscribers (tenant_id, code, kind, webhook_url, signing_secret, topics, halt_ack_sla)
                             VALUES (%s,%s,%s,%s,%s,%s, make_interval(mins => %s)) RETURNING subscriber_id""",
                          (caller.tenant_id, body.code, body.kind, body.webhook_url, secret, body.topics,
                           body.halt_ack_sla_minutes)).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="subscriber.create",
                     resource=f"subscriber:{body.code}", details={"kind": body.kind, "topics": body.topics})
    return {"subscriber_id": row["subscriber_id"], "code": body.code, "signing_secret": secret.hex(),
            "note": "webhooks carry X-DPDP-Signature = hex HMAC-SHA256(secret, timestamp + '.' + body)"}


@router.get("/v1/admin/deliveries")
def deliveries(status: str = "pending", caller: Caller = Depends(require("admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT d.delivery_id, s.code AS subscriber, o.event_type, d.status, d.attempts, d.last_error,
                                     d.next_attempt_at, o.payload
                              FROM core.deliveries d JOIN core.subscribers s USING (subscriber_id)
                              JOIN core.outbox o USING (event_id)
                              WHERE d.tenant_id=%s AND d.status=%s ORDER BY o.created_at LIMIT 500""",
                           (caller.tenant_id, status)).fetchall()


@router.get("/v1/public/{tenant_slug}/contact")
def dpo_contact(tenant_slug: str):
    """Rule 9: business contact of the DPO / designated person, published for principals."""
    with db.unscoped() as cur:
        tid = cur.execute("SELECT core.tenant_by_slug(%s) AS t", (tenant_slug,)).fetchone()["t"]
    if not tid:
        raise Problem(404, "tenant_not_found")
    with db.tx(tid, "public") as cur:
        t = cur.execute("SELECT legal_name, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()
    return {"data_fiduciary": t["legal_name"], "contact": t["dpo_contact"]}


@router.post("/v1/admin/keys/rotate")
def rotate_key(caller: Caller = Depends(require("admin"))):
    """New data encryption key version for this tenant; existing data stays readable."""
    v = crypto.rotate_dek(caller.tenant_id)
    with db.tx(caller.tenant_id, caller.actor) as cur:
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="keys.rotate_dek",
                     resource="tenant_keys", details={"version": v})
    return {"active_version": v}


@router.post("/v1/admin/keys/rewrap")
def rewrap_keys(caller: Caller = Depends(require("admin"))):
    """Run after rotating the KEK in Vault/HSM: re-wraps all DEKs under the newest KEK version."""
    n = crypto.rewrap_all(caller.tenant_id)
    with db.tx(caller.tenant_id, caller.actor) as cur:
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="keys.rewrap",
                     resource="tenant_keys", details={"rewrapped": n})
    return {"rewrapped": n}
