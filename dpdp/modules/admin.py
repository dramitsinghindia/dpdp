"""Tenant bootstrap, API clients and event subscribers."""
from __future__ import annotations

import secrets
from typing import Literal

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel

from dpdp.config import settings
from dpdp.core import audit, crypto, db
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem

router = APIRouter(tags=["admin"])

ALL_SCOPES = ["consent:write", "consent:verify", "consent:admin", "consent:ack", "rights:write", "rights:admin",
              "breach:report", "breach:admin", "breach:approve", "lifecycle:admin", "erasure:receipt", "vendor:admin",
              "vendor:attest", "inventory:admin", "inventory:scan", "governance:admin", "governance:approve", "audit:read",
              "admin"]


def create_tenant(owner_cur, *, slug: str, legal_name: str, dpo_contact: dict, is_sdf: bool = False) -> tuple[dict, str]:
    """Bootstrap is the only operation that runs with the owner role (scripts/bootstrap.py)."""
    t = owner_cur.execute("""INSERT INTO core.tenants (slug, legal_name, dpo_contact, is_sdf) VALUES (%s,%s,%s,%s)
                             RETURNING tenant_id, slug""",
                          (slug, legal_name, crypto.canonical_json(dpo_contact).decode(), is_sdf)).fetchone()
    key = f"dpdp_{secrets.token_urlsafe(32)}"
    owner_cur.execute("""INSERT INTO core.api_clients (tenant_id, name, key_hash, scopes) VALUES (%s,'bootstrap-admin',%s,%s)""",
                      (t["tenant_id"], crypto.hash_api_key(key), ["admin"]))
    return t, key


class ClientIn(BaseModel):
    name: str
    scopes: list[str]


@router.post("/v1/admin/api-clients", status_code=201)
def create_client(body: ClientIn, caller: Caller = Depends(require("admin"))):
    bad = [s for s in body.scopes if s not in ALL_SCOPES]
    if bad:
        raise Problem(422, "unknown_scopes", str(bad))
    key = f"dpdp_{secrets.token_urlsafe(32)}"
    with db.tx(caller.tenant_id, caller.actor) as cur:
        row = cur.execute("""INSERT INTO core.api_clients (tenant_id, name, key_hash, scopes) VALUES (%s,%s,%s,%s)
                             RETURNING client_id""", (caller.tenant_id, body.name, crypto.hash_api_key(key), body.scopes)).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="api_client.create",
                     resource=f"api_client:{row['client_id']}", details={"name": body.name, "scopes": body.scopes})
    return {"client_id": row["client_id"], "api_key": key, "note": "shown once; store it in your secret manager"}


class SubscriberIn(BaseModel):
    code: str
    kind: Literal["internal_app", "processor", "consent_manager"]
    webhook_url: str | None = None
    topics: list[str]
    halt_ack_sla_minutes: int = 15


@router.post("/v1/admin/subscribers", status_code=201)
def create_subscriber(body: SubscriberIn, caller: Caller = Depends(require("admin"))):
    if body.webhook_url:
        host = body.webhook_url.split("/")[2].split(":")[0] if "://" in body.webhook_url else ""
        allowed = settings().allowed_egress_hosts
        if not body.webhook_url.startswith("https://") and settings().env == "production":
            raise Problem(422, "https_required")
        if allowed and host not in allowed:
            raise Problem(422, "egress_not_allowed", f"{host} is not in DPDP_ALLOWED_EGRESS_HOSTS")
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
