"""Housekeeping of short-lived operational rows, run by the worker for each tenant.

Never touched: the audit log, the consent ledger, the erasure journal, breach records, rights requests.
Kept for DPDP_NOTIFY_RETENTION_DAYS (default 400, never below 365): notices sent to Data Principals, which are
evidence that a 48-hour pre-erasure notice or a breach notice went out.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta

from psycopg import Cursor

BATCH = 5000


def _days(name: str, default: int, minimum: int = 1) -> int:
    return max(minimum, int(os.environ.get(name, str(default))))


def run(cur: Cursor, tenant_id, now: datetime) -> dict:
    otp = now - timedelta(days=_days("DPDP_OTP_RETENTION_DAYS", 1))
    sessions = now - timedelta(days=_days("DPDP_SESSION_RETENTION_DAYS", 7))
    from dpdp import regimes
    # CERT-In Directions (iv): logs kept for a rolling 180 days. Webhook delivery records are this platform's log of
    # what it sent to other systems, so they are never deleted sooner when the cert_in pack is on.
    log_floor = regimes.log_retention_days(regimes.for_tenant(cur, tenant_id))
    deliveries = now - timedelta(days=max(_days("DPDP_DELIVERY_RETENTION_DAYS", 30), log_floor))
    timers = now - timedelta(days=_days("DPDP_TIMER_RETENTION_DAYS", 90))
    notices = now - timedelta(days=_days("DPDP_NOTIFY_RETENTION_DAYS", 400, minimum=365))
    out = {}
    out["otp_challenges"] = cur.execute(
        """DELETE FROM identity.otp_challenges WHERE ctid IN (SELECT ctid FROM identity.otp_challenges
           WHERE tenant_id=%s AND created_at < %s LIMIT %s)""", (tenant_id, otp, BATCH)).rowcount
    out["verification_sessions"] = cur.execute(
        """DELETE FROM identity.verification_sessions WHERE ctid IN (SELECT ctid FROM identity.verification_sessions
           WHERE tenant_id=%s AND expires_at < %s LIMIT %s)""", (tenant_id, sessions, BATCH)).rowcount
    out["deliveries"] = cur.execute(
        """DELETE FROM core.deliveries WHERE ctid IN (SELECT ctid FROM core.deliveries
           WHERE tenant_id=%s AND status='delivered' AND delivered_at < %s LIMIT %s)""",
        (tenant_id, deliveries, BATCH)).rowcount
    out["outbox"] = cur.execute(
        """DELETE FROM core.outbox o WHERE o.ctid IN (SELECT ctid FROM core.outbox x
           WHERE x.tenant_id=%s AND x.published_at IS NOT NULL AND x.created_at < %s
             AND NOT EXISTS (SELECT 1 FROM core.deliveries d WHERE d.event_id = x.event_id) LIMIT %s)""",
        (tenant_id, deliveries, BATCH)).rowcount
    out["timers"] = cur.execute(
        """DELETE FROM core.timers WHERE ctid IN (SELECT ctid FROM core.timers
           WHERE tenant_id=%s AND status IN ('fired','cancelled') AND fire_at < %s LIMIT %s)""",
        (tenant_id, timers, BATCH)).rowcount
    out["notify_messages"] = cur.execute(
        """DELETE FROM notify.messages WHERE ctid IN (SELECT ctid FROM notify.messages
           WHERE tenant_id=%s AND status IN ('sent','skipped','dead') AND created_at < %s LIMIT %s)""",
        (tenant_id, notices, BATCH)).rowcount
    return {k: v for k, v in out.items() if v}
