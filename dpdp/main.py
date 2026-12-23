"""FastAPI application. Modules are bounded contexts with their own Postgres schema; they can be
split into separate deployments (see deploy/helm) without changing their APIs."""
from __future__ import annotations

import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse

from dpdp.core import compliance_metrics, db, observability
from dpdp.core.errors import Problem, problem_handler
from dpdp.modules import (
    admin,
    breach,
    compliance,
    consent,
    governance,
    identity,
    lifecycle,
    platform,
    portal,
    privacy,
    registry,
    rights,
    security,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    db.close_pool()


# Zero external telemetry: FastAPI's built-in OpenTelemetry hooks are switched off (our own /metrics stays local).
app = FastAPI(title="DPDP Compliance Platform", version="1.5.1", lifespan=lifespan,
              telemetry={"tracing": False, "metrics": False, "logs": False, "auto_configure": False},
              description="Consent, rights, retention, breach and audit controls for the DPDP Act 2023 and DPDP Rules 2025.")
app.add_exception_handler(Problem, problem_handler)


@app.exception_handler(RequestValidationError)
async def validation_handler(_, exc: RequestValidationError):
    return JSONResponse(status_code=422, media_type="application/problem+json",
                        content={"type": "https://dpdp.local/problems/validation", "title": "validation", "status": 422,
                                 "errors": exc.errors()})


observability.configure_logging()
_log = logging.getLogger("dpdp.http")


@app.middleware("http")
async def security_headers(request, call_next):
    rid = observability.incoming_request_id(request.headers.get("x-request-id"))
    token = observability.request_id.set(rid)
    t0 = time.perf_counter()
    try:
        resp = await call_next(request)
    except Exception:
        _log.exception("unhandled error on %s %s", request.method, request.url.path)
        raise
    finally:
        observability.request_id.reset(token)
    route = getattr(request.scope.get("route"), "path", "unmatched")
    elapsed = time.perf_counter() - t0
    observability.observe(request.method, route, resp.status_code, elapsed)
    if resp.status_code >= 500 or elapsed > 1.0:
        _log.warning("%s %s -> %s in %.0f ms (request %s)", request.method, route, resp.status_code, elapsed * 1000, rid)
    resp.headers["X-Request-ID"] = rid
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = resp.headers.get("Cache-Control", "no-store")
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.get("/metrics", include_in_schema=False)
def metrics(authorization: str | None = Header(default=None)):
    """Prometheus scrape endpoint. Set DPDP_METRICS_TOKEN to require a bearer token; keep it off the public ingress."""
    want = os.environ.get("DPDP_METRICS_TOKEN")
    if want and not hmac.compare_digest((authorization or "").removeprefix("Bearer ").strip(), want):
        raise Problem(401, "unauthenticated")
    body = observability.render()
    if compliance_metrics.enabled():
        try:
            body += "\n".join(compliance_metrics.collect()) + "\n"
        except Exception:  # noqa: BLE001 - the database being down must not hide the HTTP metrics
            _log.exception("compliance metrics unavailable")
            body += "# TYPE dpdp_compliance_metrics_up gauge\ndpdp_compliance_metrics_up 0\n"
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4")


@app.get("/healthz")
def healthz():
    with db.unscoped() as cur:
        cur.execute("SELECT 1")
    return {"status": "ok"}


for r in (admin.router, consent.router, identity.router, rights.router, lifecycle.router, breach.router,
          registry.router, governance.router, portal.router, platform.router, privacy.router, security.router, compliance.router):
    app.include_router(r)


@app.get("/v1/public/ui-config")
def ui_config():
    """Public, non-secret settings for the web console (OIDC public client with PKCE)."""
    issuer, client_id = os.environ.get("DPDP_UI_OIDC_ISSUER"), os.environ.get("DPDP_UI_OIDC_CLIENT_ID")
    oidc = ({"issuer": issuer.rstrip("/"), "client_id": client_id,
             "scope": os.environ.get("DPDP_UI_OIDC_SCOPE", "openid profile email")} if issuer and client_id else None)
    return {"oidc": oidc, "api_key_login": os.environ.get("DPDP_UI_ALLOW_API_KEY_LOGIN", "true") == "true"}


# ------------------------------------------------------------------ web UI (portal, console, vendor attestation)
_UI = Path(__file__).parent / "static" / "ui"


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/ui/console")


@app.get("/ui", include_in_schema=False)
@app.get("/ui/{path:path}", include_in_schema=False)
def ui(path: str = ""):
    index = _UI / "index.html"
    if not index.exists():
        raise Problem(404, "ui_not_built", "Run `npm run build` in web/ to build the UI.")
    target = (_UI / path).resolve()
    if path and target.is_file() and _UI.resolve() in target.parents:
        resp = FileResponse(target)
        if path.startswith("assets/"):  # content-hashed file names
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return resp
    return FileResponse(index)  # SPA fallback: client-side routes
