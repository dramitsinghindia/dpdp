"""RFC 9457 problem details."""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse


class Problem(Exception):
    def __init__(self, status: int, code: str, detail: str = "", headers: dict | None = None, **extra):
        super().__init__(detail or code)
        self.status, self.code, self.detail, self.extra = status, code, detail, extra
        self.headers = headers or {}


async def problem_handler(_: Request, exc: Problem) -> JSONResponse:
    body = {"type": f"https://dpdp.local/problems/{exc.code}", "title": exc.code,
            "status": exc.status, "detail": exc.detail, **exc.extra}
    return JSONResponse(body, status_code=exc.status, media_type="application/problem+json", headers=exc.headers)
