"""FastAPI application. Modules are bounded contexts with their own Postgres schema; they can be
split into separate deployments (see deploy/helm) without changing their APIs."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse

from dpdp.core import db
from dpdp.core.errors import Problem, problem_handler
from dpdp.modules import (
    admin,
    breach,
    consent,
    governance,
    identity,
    lifecycle,
    platform,
    portal,
    registry,
    rights,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    db.close_pool()


app = FastAPI(title="DPDP Compliance Platform", version="1.0.0", lifespan=lifespan,
              description="Consent, rights, retention, breach and audit controls for the DPDP Act 2023 and DPDP Rules 2025.")
app.add_exception_handler(Problem, problem_handler)


@app.exception_handler(RequestValidationError)
async def validation_handler(_, exc: RequestValidationError):
    return JSONResponse(status_code=422, media_type="application/problem+json",
                        content={"type": "https://dpdp.local/problems/validation", "title": "validation", "status": 422,
                                 "errors": exc.errors()})


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = resp.headers.get("Cache-Control", "no-store")
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.get("/healthz")
def healthz():
    with db.unscoped() as cur:
        cur.execute("SELECT 1")
    return {"status": "ok"}


for r in (admin.router, consent.router, identity.router, rights.router, lifecycle.router, breach.router,
          registry.router, governance.router, portal.router, platform.router):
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
