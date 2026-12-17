"""Apply SQL migrations in order and create the cluster roles.

Usage:
  DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp DPDP_APP_PASSWORD=... python scripts/migrate.py
"""
from __future__ import annotations

import os
import pathlib
import sys

import psycopg
import psycopg.sql

MIGRATIONS = pathlib.Path(__file__).resolve().parent.parent / "migrations"


def ensure_roles(conn: psycopg.Connection, app_password: str) -> None:
    for role in ("dpdp_app", "dpdp_auditor"):
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
        if not exists:
            conn.execute(f'CREATE ROLE "{role}" LOGIN NOSUPERUSER NOBYPASSRLS')
    try:
        conn.execute(
            psycopg.sql.SQL("ALTER ROLE dpdp_app PASSWORD {}").format(psycopg.sql.Literal(app_password))
        )
    except psycopg.errors.InsufficientPrivilege:
        # The roles were created by a DBA; their password is managed there.
        print("note: not allowed to set the dpdp_app password; leaving it as the DBA set it", file=sys.stderr)


def migrate(owner_dsn: str, app_password: str) -> list[str]:
    applied: list[str] = []
    with psycopg.connect(owner_dsn, autocommit=True) as conn:
        ensure_roles(conn, app_password)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS public.schema_migrations (name text PRIMARY KEY, applied_at timestamptz DEFAULT now())"
        )
        done = {r[0] for r in conn.execute("SELECT name FROM public.schema_migrations")}
        for path in sorted(MIGRATIONS.glob("*.sql")):
            if path.name in done:
                continue
            with conn.transaction():
                conn.execute(path.read_text())
                conn.execute("INSERT INTO public.schema_migrations (name) VALUES (%s)", (path.name,))
            applied.append(path.name)
    return applied


if __name__ == "__main__":
    dsn = os.environ.get("DPDP_OWNER_DSN")
    if not dsn:
        sys.exit("DPDP_OWNER_DSN is required")
    names = migrate(dsn, os.environ.get("DPDP_APP_PASSWORD", "dpdp_app"))
    print("applied:", ", ".join(names) or "nothing new")
