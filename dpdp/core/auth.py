"""API-key authentication with scopes.

In a full deployment the gateway (Envoy + OPA) validates OIDC/JWT for people and mTLS client
certificates for services, and forwards the subject; this module is the in-process equivalent
so the platform is secure when run on its own.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, Header

from dpdp.core import crypto, db
from dpdp.core.errors import Problem


@dataclass(frozen=True)
class Caller:
    client_id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    scopes: frozenset[str]

    @property
    def actor(self) -> str:
        return f"client:{self.name}"

    def has(self, scope: str) -> bool:
        return "admin" in self.scopes or scope in self.scopes


def authenticate(authorization: str | None = Header(default=None)) -> Caller:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Problem(401, "unauthenticated", "Bearer API key required")
    key = authorization.split(" ", 1)[1].strip()
    with db.unscoped() as cur:
        row = cur.execute("SELECT * FROM core.authenticate(%s)", (crypto.hash_api_key(key),)).fetchone()
    if not row:
        raise Problem(401, "unauthenticated", "unknown or inactive API key")
    return Caller(row["client_id"], row["tenant_id"], row["name"], frozenset(row["scopes"]))


def require(*scopes: str):
    def dep(caller: Caller = Depends(authenticate)) -> Caller:
        if not any(caller.has(s) for s in scopes):
            raise Problem(403, "forbidden", f"requires one of scopes {list(scopes)}")
        return caller
    return dep
