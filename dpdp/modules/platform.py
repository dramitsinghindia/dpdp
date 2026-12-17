"""Platform operator API for the multi-tenant SaaS profile.

The operator (the company running the platform for many Data Fiduciaries) provisions tenants, sets plans,
rate limits and Data Principal quotas, and suspends or reactivates tenants. Operator calls never see tenant
data: they go through security-definer functions that expose only the tenant registry.

Authentication: `Authorization: Bearer <operator token>`, checked against DPDP_OPERATOR_TOKEN_SHA256 (hex SHA-256 of
the token, so the token itself is never stored in configuration). With no hash configured, the API is disabled.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, Field

from dpdp.core import crypto, db
from dpdp.core.errors import Problem

router = APIRouter(prefix="/v1/platform", tags=["platform-operator"])


def operator(authorization: str | None = Header(default=None)) -> str:
    expected = os.environ.get("DPDP_OPERATOR_TOKEN_SHA256", "").strip().lower()
    if not expected:
        raise Problem(404, "not_enabled", "the operator API is disabled (set DPDP_OPERATOR_TOKEN_SHA256)")
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Problem(401, "unauthenticated")
    got = hashlib.sha256(authorization.split(" ", 1)[1].strip().encode()).hexdigest()
    if not hmac.compare_digest(got, expected):
        raise Problem(401, "unauthenticated")
    return "operator"


class DpoIn(BaseModel):
    name: str
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    phone: str = ""
    address: str = ""


class TenantIn(BaseModel):
    slug: str = Field(pattern=r"^[a-z][a-z0-9-]{2,39}$")
    legal_name: str = Field(min_length=2)
    dpo: DpoIn
    is_sdf: bool = False
    plan: str = "standard"
    rate_limit_per_min: int | None = Field(None, gt=0)
    max_principals: int | None = Field(None, gt=0)


class TenantPatch(BaseModel):
    status: Literal["active", "suspended"] | None = None
    reason: str | None = None
    plan: str | None = None
    rate_limit_per_min: int | None = Field(None, gt=0)
    max_principals: int | None = Field(None, gt=0)
    is_sdf: bool | None = None


@router.get("/tenants")
def list_tenants(_: str = Depends(operator)):
    with db.unscoped() as cur:
        return cur.execute("SELECT * FROM core.op_list_tenants()").fetchall()


@router.post("/tenants", status_code=201)
def create_tenant(body: TenantIn, _: str = Depends(operator)):
    key = f"dpdp_{secrets.token_urlsafe(32)}"
    with db.unscoped() as cur:
        if cur.execute("SELECT 1 FROM core.op_list_tenants() WHERE slug=%s", (body.slug,)).fetchone():
            raise Problem(409, "slug_taken")
        tid = cur.execute("SELECT core.op_create_tenant(%s,%s,%s,%s,%s,%s,%s,%s) AS t",
                          (body.slug, body.legal_name, json.dumps(body.dpo.model_dump()), body.is_sdf, body.plan,
                           crypto.hash_api_key(key), body.rate_limit_per_min, body.max_principals)).fetchone()["t"]
    from dpdp.core import audit
    with db.tx(tid, "operator") as cur:
        audit.record(cur, tid, actor_type="system", actor_id="platform-operator", action="tenant.provision",
                     resource=f"tenant:{body.slug}", details={"plan": body.plan, "is_sdf": body.is_sdf})
    return {"tenant_id": tid, "slug": body.slug, "admin_api_key": key,
            "note": "give this key to the tenant's administrator once; it is not shown again"}


@router.patch("/tenants/{tenant_id}")
def update_tenant(tenant_id: uuid.UUID, body: TenantPatch, _: str = Depends(operator)):
    if body.status == "suspended" and not (body.reason and len(body.reason) >= 5):
        raise Problem(422, "reason_required", "give a reason when suspending a tenant")
    with db.unscoped() as cur:
        ok = cur.execute("SELECT core.op_update_tenant(%s,%s,%s,%s,%s,%s,%s) AS ok",
                         (tenant_id, body.status, body.reason, body.plan, body.rate_limit_per_min, body.max_principals,
                          body.is_sdf)).fetchone()["ok"]
        if not ok:
            raise Problem(404, "tenant_not_found")
        row = cur.execute("SELECT * FROM core.op_list_tenants() WHERE tenant_id=%s", (tenant_id,)).fetchone()
    from dpdp.core import auth
    auth._auth_cache.clear()  # suspension and new limits apply at once in this process
    from dpdp.core import audit
    with db.tx(tenant_id, "operator") as cur:
        audit.record(cur, tenant_id, actor_type="system", actor_id="platform-operator", action="tenant.update",
                     resource=f"tenant:{row['slug']}", details=body.model_dump(exclude_none=True))
    return row


