"""Per-law rule packs.

Each law is a JSON pack in this folder: rights and their deadlines, allowed legal bases, breach
notification duties and notice checklists. The code below only interprets packs, so adding a law
means adding a pack (and, for a genuinely new kind of duty, a small handler), not rewriting modules.

A tenant enables one or more regimes (core.tenants.regimes, default {dpdp}). The first one is the
tenant's default for new rights requests. With only 'dpdp' enabled every behaviour is exactly what
it was before packs existed.

Packs carry the date they were last checked against official sources ("reviewed"). Laws change:
re-check them on a schedule, and override a pack with DPDP_REGIME_DIR if your counsel disagrees.
"""
from __future__ import annotations

import calendar
import json
import os
import pathlib
from datetime import UTC, date, datetime, timedelta
from functools import lru_cache

from dpdp.config import settings
from dpdp.core.errors import Problem

PACK_DIR = pathlib.Path(__file__).resolve().parent
REQUEST_TYPES = ("access", "correction", "completion", "updating", "erasure", "nomination", "grievance",
                 "restriction", "portability", "objection", "opt_out", "limit_sensitive")
ALL_BASES = ("consent", "legitimate_use", "contract", "legal_obligation", "vital_interests", "public_task",
             "legitimate_interests", "notice")
_DURATION_KEYS = {"days", "months", "hours", "business_days", "setting", "rule", "cap_days", "from"}


def _validate(p: dict, where: str) -> dict:
    for k in ("code", "name", "reviewed", "regulator", "lawful_bases", "rights", "breach", "notice_elements"):
        if k not in p:
            raise ValueError(f"{where}: missing {k}")
    bad = set(p["lawful_bases"]) - set(ALL_BASES)
    if bad:
        raise ValueError(f"{where}: unknown lawful bases {sorted(bad)}")
    if p.get("kind", "privacy") == "privacy" and not p["rights"]:
        raise ValueError(f"{where}: a privacy law needs rights")
    for c in p.get("controls", []):
        if not {"id", "label", "activity"} <= set(c):
            raise ValueError(f"{where}: control needs id, label, activity")
    for t, r in p["rights"].items():
        if t not in REQUEST_TYPES:
            raise ValueError(f"{where}: unknown right {t}")
        for part in ("deadline", "extension", "ack"):
            if part in r and not set(r[part]) <= _DURATION_KEYS:
                raise ValueError(f"{where}: bad {part} for {t}")
        if "deadline" not in r:
            raise ValueError(f"{where}: {t} has no deadline")
    for b in p["breach"]:
        if not {"recipient", "label", "due"} <= set(b):
            raise ValueError(f"{where}: breach duty needs recipient, label, due")
    return p


@lru_cache
def packs() -> dict[str, dict]:
    out: dict[str, dict] = {}
    dirs = [PACK_DIR]
    if os.environ.get("DPDP_REGIME_DIR"):
        dirs.append(pathlib.Path(os.environ["DPDP_REGIME_DIR"]))  # site overrides win
    for d in dirs:
        for f in sorted(d.glob("*.json")):
            p = _validate(json.loads(f.read_text(encoding="utf-8")), str(f))
            out[p["code"]] = p
    return out


def get(code: str) -> dict:
    p = packs().get(code)
    if not p:
        raise Problem(422, "unknown_regime", code)
    return p


# ------------------------------------------------------------------ dates
def _holidays(code: str) -> set[date]:
    raw = os.environ.get(f"DPDP_HOLIDAYS_{code.upper()}", "")
    return {date.fromisoformat(d.strip()) for d in raw.split(",") if d.strip()}


def _working(d: date, hol: set[date]) -> bool:
    return d.weekday() < 5 and d not in hol


def add_months(start: datetime, months: int) -> datetime:
    """Corresponding date N months later; the last day of the month when there is none (31 Mar + 1 = 30 Apr)."""
    m = start.month - 1 + months
    y, m = start.year + m // 12, m % 12 + 1
    return start.replace(year=y, month=m, day=min(start.day, calendar.monthrange(y, m)[1]))


def add_business_days(start: datetime, n: int, hol: set[date]) -> datetime:
    d = start
    while n > 0:
        d += timedelta(days=1)
        if _working(d.date(), hol):
            n -= 1
    return d


def apply(start: datetime, rule: dict, code: str) -> datetime | None:
    """Apply a duration rule to a start time. None means 'without (undue) delay': no fixed clock."""
    if "rule" in rule:
        return None
    hol = _holidays(code)
    if "setting" in rule:
        end = start + getattr(settings(), rule["setting"])
        if "cap_days" in rule:
            end = min(end, start + timedelta(days=rule["cap_days"]))
        return end
    if "hours" in rule:
        return start + timedelta(hours=rule["hours"])
    if "business_days" in rule:
        return add_business_days(start, rule["business_days"], hol)
    end = add_months(start, rule["months"]) if "months" in rule else start + timedelta(days=rule["days"])
    if get(code).get("roll_to_working_day"):
        while not _working(end.date(), hol):
            end += timedelta(days=1)
    return end


def _plus(a: dict, b: dict) -> dict:
    """Deadline plus extension, both counted from the start (one month + two months = three months)."""
    out = dict(a)
    for k in ("days", "months", "business_days"):
        if k in b:
            out[k] = out.get(k, 0) + b[k]
    return out


# ------------------------------------------------------------------ rights
def right(code: str, req_type: str) -> dict:
    r = get(code)["rights"].get(req_type)
    if not r:
        supported = ", ".join(get(code)["rights"])
        raise Problem(422, "right_not_in_regime", f"{req_type} is not a right under {code}; supported: {supported}")
    return r


def request_due(code: str, req_type: str, received: datetime) -> datetime:
    return apply(received, right(code, req_type)["deadline"], code)  # type: ignore[return-value]


def extended_due(code: str, req_type: str, received: datetime) -> datetime:
    r = right(code, req_type)
    if "extension" not in r:
        raise Problem(409, "no_extension", f"{code} allows no extension for {req_type}")
    return apply(received, _plus(r["deadline"], r["extension"]), code)  # type: ignore[return-value]


def ack_due(code: str, req_type: str, received: datetime) -> datetime | None:
    r = right(code, req_type)
    return apply(received, r["ack"], code) if "ack" in r else None


# ------------------------------------------------------------------ tenants
def for_tenant(cur, tenant_id) -> list[str]:
    """The tenant's enabled laws, read in the caller's transaction. Not cached: with several API replicas a
    per-process cache let a replica apply the old laws for a while after another replica changed them."""
    row = cur.execute("SELECT regimes FROM core.tenants WHERE tenant_id=%s", (tenant_id,)).fetchone()
    return list(row["regimes"]) if row and row["regimes"] else ["dpdp"]


def forget_tenant(tenant_id) -> None:
    """Kept for callers written against the old cache; nothing is cached now."""


def is_privacy(code: str) -> bool:
    return get(code).get("kind", "privacy") == "privacy"


def primary(codes: list[str]) -> str:
    """The default law for rights requests: the first enabled privacy law (security packs have no rights)."""
    return next((c for c in codes if is_privacy(c)), "dpdp")


def pick(cur, tenant_id, requested: str | None) -> str:
    enabled = for_tenant(cur, tenant_id)
    if requested is None:
        return primary(enabled)
    if requested not in enabled:
        raise Problem(422, "regime_not_enabled", f"{requested} is not enabled for this organisation")
    return requested


def allowed_bases(codes: list[str]) -> set[str]:
    return {b for c in codes for b in get(c)["lawful_bases"]}


def log_retention_days(codes: list[str]) -> int:
    return max([get(c).get("log_retention_days", 0) for c in codes] or [0])


def honours_gpc(codes: list[str]) -> bool:
    return any(get(c).get("honours_gpc") for c in codes)


# ------------------------------------------------------------------ breach
def breach_duties(codes: list[str], aware_at: datetime, protected_systems: list[str] | None = None) -> list[dict]:
    """The notification duties each enabled law adds for one incident, with fixed deadlines where the law has one."""
    out = []
    for c in codes:
        for b in get(c)["breach"]:
            if b.get("condition") == "affects_protected_system" and not protected_systems:
                continue
            due = b["due"]
            fixed = None if "rule" in due or due.get("from", "aware_at") != "aware_at" else apply(aware_at, due, c)
            out.append({"regime": c, "recipient": b["recipient"], "label": b["label"], "ref": b.get("ref"),
                        "condition": b.get("condition"), "due_at": fixed,
                        "due_rule": due.get("rule") or (f"after:{due['from']}" if due.get("from", "aware_at") != "aware_at" else None)})
    return out


def follow_on_due(code: str, recipient: str, start: datetime) -> datetime | None:
    for b in get(code)["breach"]:
        if b["recipient"] == recipient:
            return apply(start, b["due"], code)
    return None


def now() -> datetime:
    return datetime.now(UTC)
