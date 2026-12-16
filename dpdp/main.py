"""FastAPI application. Modules are bounded contexts with their own Postgres schema; they can be
split into separate deployments (see deploy/helm) without changing their APIs."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from dpdp.core import db
from dpdp.core.errors import Problem, problem_handler
from dpdp.modules import admin, breach, consent, governance, identity, lifecycle, registry, rights


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    db.close_pool()


app = FastAPI(title="DPDP Compliance Platform", version="0.1.0", lifespan=lifespan,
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
          registry.router, governance.router):
    app.include_router(r)
