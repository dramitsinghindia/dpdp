"""Runtime configuration, read once from the environment (12-factor)."""
from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache

# English + the 22 Eighth Schedule languages (BCP 47 tags).
EIGHTH_SCHEDULE_LOCALES = [
    "as-IN", "bn-IN", "brx-IN", "doi-IN", "gu-IN", "hi-IN", "kn-IN", "ks-IN", "kok-IN", "mai-IN", "ml-IN",
    "mni-IN", "mr-IN", "ne-IN", "or-IN", "pa-IN", "sa-IN", "sat-IN", "sd-IN", "ta-IN", "te-IN", "ur-IN",
]
REQUIRED_NOTICE_LOCALES = ["en-IN", *EIGHTH_SCHEDULE_LOCALES]
RTL_LOCALES = {"ur-IN", "ks-IN", "sd-IN"}

# Purpose tags that are never allowed for children (Section 9(3)).
MINOR_BLOCKED_TAGS = {"tracking", "behavioural_monitoring", "profiling", "targeted_ads"}


def _b64_env(name: str, default_len: int = 32) -> bytes:
    raw = os.environ.get(name)
    if raw:
        key = base64.b64decode(raw)
        if len(key) != default_len:
            raise RuntimeError(f"{name} must decode to {default_len} bytes")
        return key
    if os.environ.get("DPDP_ENV", "dev") == "production":
        raise RuntimeError(f"{name} must be set in production")
    # Deterministic dev key so local restarts can still decrypt; never used in production.
    return (name.encode() * 8)[:default_len]


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: os.environ.get(
        "DPDP_DATABASE_URL", "postgresql://dpdp_app@localhost/dpdp"))
    env: str = field(default_factory=lambda: os.environ.get("DPDP_ENV", "dev"))
    master_key: bytes = field(default_factory=lambda: _b64_env("DPDP_MASTER_KEY"))
    signing_seed: bytes = field(default_factory=lambda: _b64_env("DPDP_SIGNING_SEED"))
    signing_key_id: str = field(default_factory=lambda: os.environ.get("DPDP_SIGNING_KEY_ID", "dev-ed25519-1"))
    public_base_url: str = field(default_factory=lambda: os.environ.get("DPDP_PUBLIC_BASE_URL", "http://localhost:8000"))
    verify_cache_ttl: int = field(default_factory=lambda: int(os.environ.get("DPDP_VERIFY_CACHE_TTL", "30")))
    breach_report_window: timedelta = timedelta(hours=72)
    pre_erasure_notice: timedelta = timedelta(hours=48)
    grievance_max: timedelta = timedelta(days=90)
    default_dsar_sla: timedelta = field(default_factory=lambda: timedelta(days=int(os.environ.get("DPDP_DSAR_SLA_DAYS", "30"))))
    cm_max_clock_skew: timedelta = timedelta(minutes=5)
    # CERT-In Directions (i): NIC and NPL time servers, as named in CERT-In's FAQ. Air-gapped sites point this at an
    # internal server traceable to them.
    ntp_servers: list[str] = field(default_factory=lambda: [h.strip() for h in os.environ.get(
        "DPDP_NTP_SERVERS", "samay1.nic.in,samay2.nic.in,time.nplindia.org").split(",") if h.strip()])
    allowed_egress_hosts: tuple[str, ...] = field(default_factory=lambda: tuple(
        h for h in os.environ.get("DPDP_ALLOWED_EGRESS_HOSTS", "").split(",") if h))


@lru_cache
def settings() -> Settings:
    return Settings()
