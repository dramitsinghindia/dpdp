"""Transactional outbox, webhook fan-out and durable timers."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from psycopg import Cursor

from dpdp.core import crypto


def now() -> datetime:
    return datetime.now(timezone.utc)


def emit(cur: Cursor, tenant_id, topic: str, event_type: str, aggregate_key: str, data: dict[str, Any],
         exclude_subscriber=None) -> uuid.UUID:
    """Write an event in the caller's transaction (CloudEvents 1.0 envelope) and fan it out
    to every active subscriber of the topic as a pending delivery."""
    event_id = uuid.uuid4()
    envelope = {"specversion": "1.0", "id": str(event_id), "source": "dpdp-platform", "type": event_type,
                "time": now().isoformat(), "subject": aggregate_key, "datacontenttype": "application/json",
                "data": data}
    cur.execute("""INSERT INTO core.outbox (event_id, tenant_id, topic, aggregate_key, event_type, payload)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (event_id, tenant_id, topic, aggregate_key, event_type, crypto.canonical_json(envelope).decode()))
    cur.execute("""INSERT INTO core.deliveries (tenant_id, event_id, subscriber_id)
                   SELECT tenant_id, %s, subscriber_id FROM core.subscribers
                    WHERE active AND %s = ANY(topics)
                      AND subscriber_id IS DISTINCT FROM %s""", (event_id, topic, exclude_subscriber))
    return event_id


def schedule(cur: Cursor, tenant_id, kind: str, ref_id, fire_at: datetime, payload: dict | None = None) -> uuid.UUID:
    row = cur.execute("""INSERT INTO core.timers (tenant_id, kind, ref_id, fire_at, payload)
                         VALUES (%s,%s,%s,%s,%s) RETURNING timer_id""",
                      (tenant_id, kind, ref_id, fire_at, crypto.canonical_json(payload or {}).decode())).fetchone()
    return row["timer_id"]


def cancel(cur: Cursor, tenant_id, kind: str, ref_id) -> int:
    return cur.execute("""UPDATE core.timers SET status='cancelled'
                          WHERE tenant_id=%s AND kind=%s AND ref_id=%s AND status='scheduled'""",
                       (tenant_id, kind, ref_id)).rowcount


def due_timers(cur: Cursor, tenant_id, at: datetime | None = None, limit: int = 100) -> list[dict]:
    return cur.execute("""SELECT * FROM core.timers WHERE tenant_id=%s AND status='scheduled' AND fire_at <= %s
                          ORDER BY fire_at LIMIT %s FOR UPDATE SKIP LOCKED""",
                       (tenant_id, at or now(), limit)).fetchall()


def mark_fired(cur: Cursor, timer_id) -> None:
    cur.execute("UPDATE core.timers SET status='fired', fired_at=now() WHERE timer_id=%s", (timer_id,))


def backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(3600, 2 ** min(attempts, 12)))


def emit_to(cur: Cursor, tenant_id, subscriber_id, topic: str, event_type: str, aggregate_key: str,
            data: dict[str, Any]) -> uuid.UUID:
    """Write an event addressed to exactly one subscriber (e.g. an erasure command to one system)."""
    event_id = uuid.uuid4()
    envelope = {"specversion": "1.0", "id": str(event_id), "source": "dpdp-platform", "type": event_type,
                "time": now().isoformat(), "subject": aggregate_key, "datacontenttype": "application/json",
                "data": data}
    cur.execute("""INSERT INTO core.outbox (event_id, tenant_id, topic, aggregate_key, event_type, payload)
                   VALUES (%s,%s,%s,%s,%s,%s)""",
                (event_id, tenant_id, topic, aggregate_key, event_type, crypto.canonical_json(envelope).decode()))
    if subscriber_id:
        cur.execute("INSERT INTO core.deliveries (tenant_id, event_id, subscriber_id) VALUES (%s,%s,%s)",
                    (tenant_id, event_id, subscriber_id))
    return event_id
