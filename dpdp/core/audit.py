"""Tamper-evident audit log.

`record()` is called inside the same transaction as the business change, so an action and its
audit entry commit or roll back together. Entries form a hash chain per tenant; hourly
checkpoints sign a Merkle root over a range so an export can be verified offline.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from psycopg import Cursor

from dpdp.core import crypto


def _hashable(row: dict) -> dict:
    return {k: row[k] for k in ("tenant_id", "seq", "occurred_at", "actor_type", "actor_id", "action",
                                "resource", "outcome", "purpose_code", "details")}


def record(cur: Cursor, tenant_id, *, actor_type: str, actor_id: str, action: str, resource: str,
           outcome: str = "success", details: dict[str, Any] | None = None, purpose_code: str | None = None,
           trace_id: str | None = None) -> int:
    cur.execute("INSERT INTO audit.chain_heads (tenant_id) VALUES (%s) ON CONFLICT DO NOTHING", (tenant_id,))
    head = cur.execute("SELECT last_seq, last_hash FROM audit.chain_heads WHERE tenant_id = %s FOR UPDATE",
                       (tenant_id,)).fetchone()
    seq = head["last_seq"] + 1
    occurred = datetime.now(UTC)
    row = {"tenant_id": str(tenant_id), "seq": seq, "occurred_at": occurred.isoformat(), "actor_type": actor_type,
           "actor_id": actor_id, "action": action, "resource": resource, "outcome": outcome,
           "purpose_code": purpose_code, "details": details or {}}
    row_hash = crypto.chain_hash(bytes(head["last_hash"]), row)
    cur.execute(
        """INSERT INTO audit.events (tenant_id, seq, occurred_at, actor_type, actor_id, action, resource, outcome,
                                     purpose_code, trace_id, details, prev_hash, row_hash)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (tenant_id, seq, occurred, actor_type, actor_id, action, resource, outcome, purpose_code, trace_id,
         crypto.canonical_json(row["details"]).decode(), bytes(head["last_hash"]), row_hash))
    cur.execute("UPDATE audit.chain_heads SET last_seq = %s, last_hash = %s WHERE tenant_id = %s",
                (seq, row_hash, tenant_id))
    return seq


def verify_chain(cur: Cursor, tenant_id, from_seq: int = 1, to_seq: int | None = None) -> dict:
    """Recompute every hash in a range. Returns the first break, if any."""
    prev = None
    if from_seq > 1:
        r = cur.execute("SELECT row_hash FROM audit.events WHERE tenant_id=%s AND seq=%s",
                        (tenant_id, from_seq - 1)).fetchone()
        prev = bytes(r["row_hash"]) if r else None
    q = "SELECT * FROM audit.events WHERE tenant_id=%s AND seq >= %s" + (" AND seq <= %s" if to_seq else "") + " ORDER BY seq"  # nosec B608
    params = (tenant_id, from_seq, to_seq) if to_seq else (tenant_id, from_seq)
    expected_seq, count = from_seq, 0
    for ev in cur.execute(q, params):
        if ev["seq"] != expected_seq:
            return {"valid": False, "broken_at": expected_seq, "reason": "gap"}
        if prev is not None and bytes(ev["prev_hash"]) != prev:
            return {"valid": False, "broken_at": ev["seq"], "reason": "prev_hash_mismatch"}
        row = _hashable({**ev, "tenant_id": str(ev["tenant_id"]), "occurred_at": ev["occurred_at"].astimezone(UTC).isoformat()})
        if crypto.chain_hash(bytes(ev["prev_hash"]), row) != bytes(ev["row_hash"]):
            return {"valid": False, "broken_at": ev["seq"], "reason": "row_hash_mismatch"}
        prev, expected_seq, count = bytes(ev["row_hash"]), expected_seq + 1, count + 1
    return {"valid": True, "events_checked": count, "head_hash": prev.hex() if prev else None}


EXPORT_MAX_EVENTS = 2_000_000


def export_events(cur: Cursor, tenant_id) -> list[dict]:
    """Every event in hashable form with prev/row hashes, for offline verification."""
    out = []
    for ev in cur.execute("SELECT * FROM audit.events WHERE tenant_id=%s ORDER BY seq LIMIT %s",
                          (tenant_id, EXPORT_MAX_EVENTS)):
        row = _hashable({**ev, "tenant_id": str(ev["tenant_id"]),
                         "occurred_at": ev["occurred_at"].astimezone(UTC).isoformat()})
        out.append({**row, "prev_hash": bytes(ev["prev_hash"]).hex(), "row_hash": bytes(ev["row_hash"]).hex()})
    return out


def checkpoint(cur: Cursor, tenant_id) -> dict | None:
    """Sign a Merkle root over events since the last checkpoint."""
    last = cur.execute("SELECT coalesce(max(to_seq), 0) AS s FROM audit.checkpoints WHERE tenant_id=%s",
                       (tenant_id,)).fetchone()["s"]
    rows = cur.execute("SELECT seq, row_hash FROM audit.events WHERE tenant_id=%s AND seq > %s ORDER BY seq",
                       (tenant_id, last)).fetchall()
    if not rows:
        return None
    root = crypto.merkle_root([bytes(r["row_hash"]) for r in rows])
    from_seq, to_seq = rows[0]["seq"], rows[-1]["seq"]
    msg = crypto.canonical_json({"tenant_id": str(tenant_id), "from_seq": from_seq, "to_seq": to_seq,
                                 "merkle_root": root.hex()})
    sig = crypto.sign(msg)
    cur.execute("""INSERT INTO audit.checkpoints (tenant_id, from_seq, to_seq, merkle_root, signature, key_id)
                   VALUES (%s,%s,%s,%s,%s,%s)""", (tenant_id, from_seq, to_seq, root, sig, crypto.key_id()))
    return {"from_seq": from_seq, "to_seq": to_seq, "merkle_root": root.hex(), "signature": sig.hex(),
            "key_id": crypto.key_id()}
