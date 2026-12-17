"""Production databases are owned by an ordinary role, not a superuser: FORCE RLS then applies to the owner too.
This runs migrations and bootstrap as such a role and checks the security-definer lookups still work."""
import uuid
from urllib.parse import urlsplit, urlunsplit

import psycopg
from conftest import ADMIN_DSN
from psycopg.rows import dict_row


def test_migrate_bootstrap_and_auth_as_ordinary_owner():
    role, dbname, pw = f"own_{uuid.uuid4().hex[:6]}", f"dpdp_nsu_{uuid.uuid4().hex[:6]}", "own-pw"
    with psycopg.connect(ADMIN_DSN, autocommit=True) as c:
        c.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'{pw}\' CREATEROLE NOSUPERUSER')
        c.execute(f'CREATE DATABASE "{dbname}" OWNER "{role}"')
    u = urlsplit(ADMIN_DSN)
    host = u.hostname + (f":{u.port}" if u.port else "")
    owner_dsn = urlunsplit(u._replace(netloc=f"{role}:{pw}@{host}", path=f"/{dbname}"))
    app_dsn = urlunsplit(u._replace(netloc=f"dpdp_app:dpdp_app@{host}", path=f"/{dbname}"))
    try:
        import migrate

        from dpdp.core import crypto
        from dpdp.modules.admin import create_tenant
        migrate.migrate(owner_dsn, "dpdp_app")
        with psycopg.connect(owner_dsn, row_factory=dict_row) as conn, conn.cursor() as cur:
            t, key = create_tenant(cur, slug="nsu", legal_name="NSU Ltd", dpo_contact={"email": "d@nsu.example"})
        with psycopg.connect(app_dsn, row_factory=dict_row) as conn:
            row = conn.execute("SELECT * FROM core.authenticate(%s)", (crypto.hash_api_key(key),)).fetchone()
            assert row and row["tenant_id"] == t["tenant_id"]
            assert conn.execute("SELECT core.tenant_by_slug('nsu') AS t").fetchone()["t"] == t["tenant_id"]
            # without a tenant set the app role still sees no tenant data
            assert conn.execute("SELECT count(*) AS n FROM core.api_clients").fetchone()["n"] == 0
            assert conn.execute("SELECT count(*) AS n FROM core.tenants").fetchone()["n"] == 0
    finally:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
            c.execute(f'DROP ROLE IF EXISTS "{role}"')
