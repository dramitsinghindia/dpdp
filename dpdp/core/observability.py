"""Request IDs, structured logs and Prometheus metrics. Nothing leaves your network: /metrics is scraped by your own
Prometheus, and logs go to stdout for your own collector.

Settings: DPDP_LOG_FORMAT (json | text; json by default in production), DPDP_LOG_LEVEL, DPDP_METRICS_TOKEN (if set,
/metrics needs `Authorization: Bearer <token>`).
"""
from __future__ import annotations

import contextvars
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import defaultdict

request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
_RID = re.compile(r"^[A-Za-z0-9._\-]{8,64}$")

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
_lock = threading.Lock()
_requests: dict[tuple, int] = defaultdict(int)
_latency_buckets: dict[tuple, list[int]] = {}
_latency_sum: dict[tuple, float] = defaultdict(float)
_latency_count: dict[tuple, int] = defaultdict(int)
_counters: dict[tuple, int] = defaultdict(int)
_started = time.time()


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), "level": record.levelname, "logger": record.name,
               "msg": record.getMessage(), "request_id": request_id.get()}
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False)


def configure_logging() -> None:
    fmt = os.environ.get("DPDP_LOG_FORMAT", "json" if os.environ.get("DPDP_ENV") == "production" else "text")
    root = logging.getLogger()
    if any(getattr(h, "_dpdp", False) for h in root.handlers):
        return
    h = logging.StreamHandler()
    h._dpdp = True  # type: ignore[attr-defined]
    h.setFormatter(JsonFormatter() if fmt == "json" else
                   logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(h)
    root.setLevel(os.environ.get("DPDP_LOG_LEVEL", "INFO"))


def incoming_request_id(header: str | None) -> str:
    return header if header and _RID.match(header) else uuid.uuid4().hex


def observe(method: str, route: str, status: int, seconds: float) -> None:
    key = (method, route, str(status))
    lkey = (method, route)
    with _lock:
        _requests[key] += 1
        b = _latency_buckets.setdefault(lkey, [0] * len(BUCKETS))
        for i, le in enumerate(BUCKETS):
            if seconds <= le:
                b[i] += 1
        _latency_sum[lkey] += seconds
        _latency_count[lkey] += 1


def count(name: str, **labels: str) -> None:
    with _lock:
        _counters[(name, tuple(sorted(labels.items())))] += 1


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render() -> str:
    lines = ["# HELP dpdp_http_requests_total HTTP requests by route and status.",
             "# TYPE dpdp_http_requests_total counter"]
    with _lock:
        for (m, r, s), n in sorted(_requests.items()):
            lines.append(f'dpdp_http_requests_total{{method="{m}",route="{_esc(r)}",status="{s}"}} {n}')
        lines += ["# HELP dpdp_http_request_seconds Request latency.", "# TYPE dpdp_http_request_seconds histogram"]
        for (m, r), b in sorted(_latency_buckets.items()):
            lab = f'method="{m}",route="{_esc(r)}"'
            for le, n in zip(BUCKETS, b, strict=True):
                lines.append(f'dpdp_http_request_seconds_bucket{{{lab},le="{le}"}} {n}')
            lines.append(f'dpdp_http_request_seconds_bucket{{{lab},le="+Inf"}} {_latency_count[(m, r)]}')
            lines.append(f"dpdp_http_request_seconds_sum{{{lab}}} {_latency_sum[(m, r)]:.6f}")
            lines.append(f"dpdp_http_request_seconds_count{{{lab}}} {_latency_count[(m, r)]}")
        names = sorted({n for n, _ in _counters})
        for name in names:
            lines.append(f"# TYPE {name} counter")
            for (n, labels), v in sorted(_counters.items()):
                if n == name:
                    lab = ",".join(f'{k}="{_esc(val)}"' for k, val in labels)
                    lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")
    lines += ["# TYPE dpdp_process_start_time_seconds gauge", f"dpdp_process_start_time_seconds {_started:.0f}"]
    return "\n".join(lines) + "\n"
