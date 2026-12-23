"""Database access with tenant context.

Every unit of work runs in one transaction that first sets `app.tenant_id` (and `app.actor`)
with SET LOCAL semantics, so PostgreSQL row-level security scopes every query to that tenant.
"""
from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from psycopg import Cursor
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from dpdp.config import settings

_pool: ConnectionPool | None = None


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(settings().database_url, min_size=1, max_size=int(os.environ.get("DPDP_DB_POOL_MAX", "10")), open=True,
                               kwargs={"row_factory": dict_row})
    return _pool


_on_close: list = []


def on_close(fn) -> None:
    """Register a callback that close_pool() runs (other pools that must close with the main one)."""
    if fn not in _on_close:
        _on_close.append(fn)


def close_pool() -> None:
    global _pool
    for fn in _on_close:
        fn()
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def tx(tenant_id: uuid.UUID | str | None, actor: str = "system") -> Iterator[Cursor]:
    """Open a transaction scoped to a tenant. Commits on success, rolls back on error."""
    with pool().connection() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.actor', %s, true)",
                            ("" if tenant_id is None else str(tenant_id), actor))
                yield cur


@contextmanager
def unscoped() -> Iterator[Cursor]:
    """A transaction with no tenant set: RLS hides every tenant row. Used only for
    security-definer lookups (authentication, tenant by slug) and the tenant list."""
    with tx(None, "system") as cur:
        yield cur
