"""Load test for the consent verification hot path (the call every application makes before processing).

    python scripts/loadtest.py --base http://localhost:8000 --key $DPDP_API_KEY --purpose marketing_email \
        --principals 1000 --concurrency 64 --duration 60 [--seed]

--seed records consent for loadtest_0..N-1 first (needs a published notice; pass --notice and --notice-version).
Reports throughput, error rate and latency percentiles, and exits non-zero if p99 exceeds --p99-budget-ms.
"""
from __future__ import annotations

import argparse
import asyncio
import random
import statistics
import sys
import time
from datetime import UTC, datetime

import httpx


async def seed(c: httpx.AsyncClient, a) -> None:
    n = await c.get("/v1/notices")
    n.raise_for_status()
    notice = next(x for x in n.json() if x["notice_code"] == a.notice and x["version"] == a.notice_version)
    for i in range(a.principals):
        r = await c.post("/v1/consent", json={
            "principal_ref": f"loadtest_{i}",
            "notice": {"code": a.notice, "version": a.notice_version, "content_hash": notice["content_hash"]},
            "locale": "en-IN", "occurred_at": datetime.now(UTC).isoformat(),
            "decisions": [{"purpose": a.purpose, "status": "granted"}], "evidence": {"ui_action": "loadtest"}})
        if r.status_code >= 300:
            sys.exit(f"seed failed: {r.status_code} {r.text}")


async def worker(c: httpx.AsyncClient, a, stop: float, lat: list[float], errors: list[int]) -> None:
    while time.perf_counter() < stop:
        params = {"principal_ref": f"loadtest_{random.randrange(a.principals)}", "purpose": a.purpose}  # noqa: S311
        t0 = time.perf_counter()
        try:
            r = await c.get("/v1/consent/verify", params=params)
            ok = r.status_code == 200
        except httpx.HTTPError:
            ok = False
        lat.append((time.perf_counter() - t0) * 1000)
        if not ok:
            errors.append(1)


async def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--base", default="http://localhost:8000")
    p.add_argument("--key", required=True)
    p.add_argument("--purpose", default="marketing_email")
    p.add_argument("--principals", type=int, default=1000)
    p.add_argument("--concurrency", type=int, default=64)
    p.add_argument("--duration", type=float, default=30)
    p.add_argument("--seed", action="store_true")
    p.add_argument("--notice", default="web_signup")
    p.add_argument("--notice-version", type=int, default=1)
    p.add_argument("--p99-budget-ms", type=float, default=50)
    a = p.parse_args()
    limits = httpx.Limits(max_connections=a.concurrency, max_keepalive_connections=a.concurrency)
    async with httpx.AsyncClient(base_url=a.base, headers={"Authorization": f"Bearer {a.key}"}, limits=limits,
                                 timeout=10) as c:
        if a.seed:
            await seed(c, a)
        lat: list[float] = []
        errors: list[int] = []
        stop = time.perf_counter() + a.duration
        t0 = time.perf_counter()
        await asyncio.gather(*(worker(c, a, stop, lat, errors) for _ in range(a.concurrency)))
        elapsed = time.perf_counter() - t0
    if not lat:
        print("no requests completed")
        return 1
    lat.sort()
    pct = lambda q: lat[min(len(lat) - 1, int(q * len(lat)))]  # noqa: E731
    print(f"requests {len(lat)}  rps {len(lat) / elapsed:.0f}  errors {len(errors)} ({100 * len(errors) / len(lat):.2f}%)")
    print(f"latency ms  p50 {pct(.5):.1f}  p95 {pct(.95):.1f}  p99 {pct(.99):.1f}  max {lat[-1]:.1f}  mean {statistics.fmean(lat):.1f}")
    return 0 if pct(.99) <= a.p99_budget_ms and not errors else 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
