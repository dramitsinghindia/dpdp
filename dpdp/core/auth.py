"""Authentication.

Three kinds of callers:

* Services: `Authorization: Bearer dpdp_<api key>` with scopes (core.api_clients).
* Staff (DPO, privacy ops, auditors): `Authorization: Bearer <OIDC JWT>` from your IdP (Keycloak, Azure AD,
  Okta...). Validated against the issuer's JWKS, MFA enforced through `amr`/`acr`, roles mapped to scopes.
    DPDP_OIDC_ISSUER, DPDP_OIDC_AUDIENCE, DPDP_OIDC_JWKS_URL (defaults to <issuer>/protocol/openid-connect/certs),
    DPDP_OIDC_TENANT_CLAIM (default 'dpdp_tenant', value = tenant slug), DPDP_OIDC_REQUIRE_MFA (default true),
    DPDP_OIDC_MFA_ACR (comma list of acceptable acr values), DPDP_ROLE_SCOPES (JSON role -> scopes).
* Data Principals on the self-service portal: a short-lived session signed by the platform key after OTP.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass
from functools import lru_cache

from fastapi import Depends, Header

from dpdp.core import crypto, db
from dpdp.core.errors import Problem

DEFAULT_ROLE_SCOPES = {
    "dpdp-admin": ["admin"],
    "dpo": ["consent:admin", "rights:admin", "breach:admin", "breach:approve", "lifecycle:admin", "vendor:admin",
            "inventory:admin", "governance:admin", "governance:approve", "security:admin", "audit:read"],
    "privacy-ops": ["consent:admin", "rights:admin", "breach:report", "lifecycle:admin", "vendor:admin", "inventory:admin",
                    "governance:admin"],
    "security": ["breach:report", "breach:admin", "security:admin", "audit:read"],
    "auditor": ["audit:read"],
}


@dataclass(frozen=True)
class Caller:
    client_id: uuid.UUID | None
    tenant_id: uuid.UUID
    name: str
    scopes: frozenset[str]
    kind: str = "service"          # service | staff

    @property
    def actor(self) -> str:
        return f"{'user' if self.kind == 'staff' else 'client'}:{self.name}"

    def has(self, scope: str) -> bool:
        return "admin" in self.scopes or scope in self.scopes


# Successful API key lookups are cached briefly so the hot path (consent verify) does not hit the database for
# authentication on every call. Revocation in this process takes effect at once (forget_key); other API processes
# pick it up within AUTH_CACHE_SECONDS.
AUTH_CACHE_SECONDS = float(os.environ.get("DPDP_AUTH_CACHE_SECONDS", "15"))
_auth_cache: dict[bytes, tuple[float, dict]] = {}
_last_touch: dict = {}
TOUCH_EVERY = 300.0


def forget_key(key_hash: bytes) -> None:
    _auth_cache.pop(bytes(key_hash), None)


def _api_key(key: str) -> Caller:
    h = crypto.hash_api_key(key)
    now = time.monotonic()
    hit = _auth_cache.get(h)
    if hit and now - hit[0] < AUTH_CACHE_SECONDS:
        row = hit[1]
    else:
        with db.unscoped() as cur:
            row = cur.execute("SELECT * FROM core.authenticate(%s)", (h,)).fetchone()
        if not row:
            _auth_cache.pop(h, None)
            raise Problem(401, "unauthenticated", "unknown, expired or revoked API key, or the tenant is suspended")
        if len(_auth_cache) > 10_000:
            _auth_cache.clear()
        _auth_cache[h] = (now, row)
    if row["expires_at"] is not None and row["expires_at"].timestamp() <= time.time():
        _auth_cache.pop(h, None)
        raise Problem(401, "unauthenticated", "unknown, expired or revoked API key, or the tenant is suspended")
    _rate_limit(row["tenant_id"], row["rate_limit_per_min"])
    if now - _last_touch.get(row["client_id"], -1e9) > TOUCH_EVERY:
        _last_touch[row["client_id"]] = now
        with db.tx(row["tenant_id"], "auth") as cur:
            cur.execute("UPDATE core.api_clients SET last_used_at=now() WHERE client_id=%s", (row["client_id"],))
    return Caller(row["client_id"], row["tenant_id"], row["name"], frozenset(row["scopes"]))


# Per-tenant request budget set by the platform operator (SaaS profile). Counted per API process in one-minute
# windows; with N replicas the effective ceiling is N times the limit, so set it with that in mind.
_windows: dict = {}


def _rate_limit(tenant_id, limit: int | None) -> None:
    if not limit:
        return
    window = int(time.time() // 60)
    key = (tenant_id, window)
    n = _windows.get(key, 0) + 1
    _windows[key] = n
    if len(_windows) > 10_000:
        for k in [k for k in _windows if k[1] < window]:
            _windows.pop(k, None)
    if n > limit:
        raise Problem(429, "rate_limited", f"tenant limit of {limit} requests a minute reached",
                      headers={"Retry-After": str(60 - int(time.time()) % 60)})


@lru_cache(maxsize=4)
def _jwks_client(url: str):
    import jwt
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=600)


_jwks_override = None


def set_jwks_client(c) -> None:
    """Tests inject a JWKS client; production fetches from the IdP inside your network."""
    global _jwks_override
    _jwks_override = c


def _oidc(token: str) -> Caller:
    import jwt
    issuer = os.environ.get("DPDP_OIDC_ISSUER")
    if not issuer:
        raise Problem(401, "unauthenticated", "OIDC is not configured")
    jwks_url = os.environ.get("DPDP_OIDC_JWKS_URL", issuer.rstrip("/") + "/protocol/openid-connect/certs")
    try:
        key = (_jwks_override or _jwks_client(jwks_url)).get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256", "ES256", "EdDSA"], issuer=issuer,
                            audience=os.environ.get("DPDP_OIDC_AUDIENCE", "dpdp-platform"),
                            options={"require": ["exp", "iat", "sub"]})
    except Exception as e:  # noqa: BLE001
        raise Problem(401, "invalid_token", str(e)[:120]) from None
    if os.environ.get("DPDP_OIDC_REQUIRE_MFA", "true").lower() == "true":
        amr = set(claims.get("amr") or [])
        ok_acr = {a for a in os.environ.get("DPDP_OIDC_MFA_ACR", "mfa,2,urn:mace:incommon:iap:silver").split(",") if a}
        if not (amr & {"mfa", "otp", "hwk", "swk", "totp", "webauthn"} or claims.get("acr") in ok_acr):
            raise Problem(401, "mfa_required", "Rule 6 access control: sign in with multi-factor authentication")
    slug = claims.get(os.environ.get("DPDP_OIDC_TENANT_CLAIM", "dpdp_tenant"))
    with db.unscoped() as cur:
        tid = cur.execute("SELECT core.tenant_by_slug(%s) AS t", (slug,)).fetchone()["t"] if slug else None
    if not tid:
        raise Problem(403, "no_tenant", "token carries no known or active tenant")
    with db.unscoped() as cur:
        _rate_limit(tid, cur.execute("SELECT core.tenant_rate_limit(%s) AS r", (tid,)).fetchone()["r"])
    roles = set(claims.get("roles") or []) | set((claims.get("realm_access") or {}).get("roles") or [])
    mapping = json.loads(os.environ.get("DPDP_ROLE_SCOPES", "null")) or DEFAULT_ROLE_SCOPES
    scopes = frozenset(s for r in roles for s in mapping.get(r, []))
    if not scopes:
        raise Problem(403, "no_role", "no DPDP role assigned to this user")
    name = claims.get("preferred_username") or claims.get("email") or claims["sub"]
    with db.tx(tid, f"user:{name}") as cur:
        cur.execute("""INSERT INTO core.staff (tenant_id, subject, email, roles) VALUES (%s,%s,%s,%s)
                       ON CONFLICT (tenant_id, subject) DO UPDATE SET email=EXCLUDED.email, roles=EXCLUDED.roles,
                         last_seen_at=now()""", (tid, claims["sub"], claims.get("email"), sorted(roles)))
    return Caller(None, tid, name, scopes, kind="staff")


def authenticate(authorization: str | None = Header(default=None)) -> Caller:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Problem(401, "unauthenticated", "Bearer token required")
    token = authorization.split(" ", 1)[1].strip()
    if token.count(".") == 2 and not token.startswith("dpdp_"):
        return _oidc(token)
    return _api_key(token)


def require(*scopes: str):
    def dep(caller: Caller = Depends(authenticate)) -> Caller:
        if not any(caller.has(s) for s in scopes):
            raise Problem(403, "forbidden", f"requires one of scopes {list(scopes)}")
        return caller
    return dep


# ----------------------------------------------------------------- Data Principal sessions
SESSION_SECONDS = 30 * 60


@dataclass(frozen=True)
class PrincipalSession:
    tenant_id: uuid.UUID
    principal_token: str
    session_id: str

    @property
    def actor(self) -> str:
        return f"principal:{self.principal_token}"


def issue_principal_session(tenant_id, principal_token: str) -> tuple[str, int]:
    exp = int(time.time()) + SESSION_SECONDS
    tok = crypto.sign_compact({"typ": "principal", "tid": str(tenant_id), "pt": principal_token,
                               "sid": crypto.new_token("ps"), "exp": exp})
    return tok, exp


def principal_session(authorization: str | None = Header(default=None)) -> PrincipalSession:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Problem(401, "unauthenticated", "sign in with the one-time code first")
    try:
        claims = crypto.verify_compact(authorization.split(" ", 1)[1].strip())
    except Exception:  # noqa: BLE001
        raise Problem(401, "invalid_session") from None
    if claims.get("typ") != "principal" or claims.get("exp", 0) < time.time():
        raise Problem(401, "session_expired")
    return PrincipalSession(uuid.UUID(claims["tid"]), claims["pt"], claims["sid"])
