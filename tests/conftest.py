"""Integration tests run against a real PostgreSQL 16 (RLS, triggers and grants are part of what is tested).

Set DPDP_TEST_OWNER_DSN to a superuser/owner DSN on a server where a scratch database may be created,
e.g. postgresql://postgres@localhost/postgres
"""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

ADMIN_DSN = os.environ.get("DPDP_TEST_OWNER_DSN", "postgresql://postgres@localhost/postgres")
DB_NAME = f"dpdp_test_{uuid.uuid4().hex[:8]}"
OWNER_DSN = ADMIN_DSN.rsplit("/", 1)[0] + f"/{DB_NAME}"
_u = urlsplit(OWNER_DSN)
APP_DSN = urlunsplit(_u._replace(netloc=f"dpdp_app:dpdp_app@{_u.hostname}" + (f":{_u.port}" if _u.port else "")))
os.environ["DPDP_DATABASE_URL"] = APP_DSN
os.environ.setdefault("DPDP_ENV", "test")


@pytest.fixture(scope="session", autouse=True)
def database():
    with psycopg.connect(ADMIN_DSN, autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{DB_NAME}"')
    import migrate
    migrate.migrate(OWNER_DSN, "dpdp_app")
    yield OWNER_DSN
    from dpdp.core import db
    db.close_pool()
    with psycopg.connect(ADMIN_DSN, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{DB_NAME}" WITH (FORCE)')


def _tenant(slug: str):
    from dpdp.modules.admin import create_tenant
    with psycopg.connect(OWNER_DSN, row_factory=dict_row) as conn, conn.cursor() as cur:
        t, key = create_tenant(cur, slug=slug, legal_name=f"{slug.title()} Pvt Ltd",
                               dpo_contact={"name": "DPO", "email": f"dpo@{slug}.example", "phone": "+91-80-1111-2222"})
    return t, key


@pytest.fixture(scope="session")
def client(database):
    from fastapi.testclient import TestClient

    from dpdp.main import app
    return TestClient(app)


class Api:
    def __init__(self, client, key, slug, tenant_id):
        self.c, self.key, self.slug, self.tenant_id = client, key, slug, tenant_id
        self.h = {"Authorization": f"Bearer {key}"}

    def get(self, url, **kw):
        return self.c.get(url, headers=self.h, **kw)

    def post(self, url, json=None, **kw):
        return self.c.post(url, headers=self.h, json=json, **kw)

    def patch(self, url, json=None, **kw):
        return self.c.patch(url, headers=self.h, json=json, **kw)


@pytest.fixture()
def api(client):
    slug = f"t{uuid.uuid4().hex[:8]}"
    t, key = _tenant(slug)
    return Api(client, key, slug, t["tenant_id"])


ITEM = {"title": "Order updates", "description": "We use your contact details to deliver and update orders.",
        "data_items": ["name", "mobile", "address"], "services_enabled": "Order delivery",
        "withdraw_url": "https://acme.example/privacy/withdraw", "rights_url": "https://acme.example/privacy/rights"}


@pytest.fixture()
def seeded(api):
    """Purposes, a published notice in all 23 locales, two systems, a processor and assets."""
    for p in [dict(code="order_fulfilment", title="Order fulfilment", data_categories=["contact", "address"], is_essential=True),
              dict(code="marketing_email", title="Marketing email", data_categories=["contact"]),
              dict(code="personalised_ads", title="Personalised ads", data_categories=["behavioural"], tags=["profiling", "targeted_ads"]),
              dict(code="fraud_prevention", title="Fraud prevention", lawful_basis="legitimate_use",
                   legitimate_use_clause="s.7(i) compliance with law", data_categories=["transaction"])]:
        assert api.post("/v1/purposes", json=p).status_code == 201
    from dpdp.config import REQUIRED_NOTICE_LOCALES
    items = [{"purpose": code, "locale": loc, "body": ITEM}
             for code in ("order_fulfilment", "marketing_email", "personalised_ads") for loc in REQUIRED_NOTICE_LOCALES]
    assert api.post("/v1/notices", json={"notice_code": "web_signup", "items": items}).status_code == 201
    r = api.post("/v1/notices/web_signup/versions/1/publish", json={})
    assert r.status_code == 200, r.text
    api.content_hash = r.json()["content_hash"]
    sub = api.post("/v1/admin/subscribers", json={"code": "crm", "kind": "internal_app", "topics": ["consent.v1", "erasure.v1"]})
    assert sub.status_code == 201
    api.post("/v1/admin/subscribers", json={"code": "mailer-hook", "kind": "processor", "topics": ["consent.v1", "erasure.v1"]})
    assert api.post("/v1/processors", json={"code": "mailer-co", "legal_name": "Mailer Co Pvt Ltd",
                                            "subscriber_code": "mailer-hook"}).status_code == 201
    assert api.post("/v1/inventory/systems", json={"code": "crm-db", "kind": "postgres", "owner_team": "crm",
                                                   "subscriber_code": "crm"}).status_code == 201
    assert api.post("/v1/inventory/systems", json={"code": "billing", "kind": "postgres", "owner_team": "finance"}).status_code == 201
    assert api.post("/v1/inventory/assets", json={"system_code": "crm-db", "locator": "public.customers.email",
                                                  "data_category": "contact", "purposes": ["marketing_email", "order_fulfilment"],
                                                  "shared_with_processors": ["mailer-co"]}).status_code == 201
    assert api.post("/v1/inventory/assets", json={"system_code": "billing", "locator": "public.invoices",
                                                  "data_category": "invoices", "purposes": ["order_fulfilment"]}).status_code == 201
    return api


def consent_body(api, ref="cust_1", decisions=None, **extra):
    return {"principal_ref": ref, "notice": {"code": "web_signup", "version": 1, "content_hash": api.content_hash},
            "locale": "ta-IN", "captured_via": "web_sdk", "occurred_at": "2026-12-16T18:42:07Z",
            "decisions": decisions or [{"purpose": "order_fulfilment", "status": "granted"},
                                       {"purpose": "marketing_email", "status": "granted"},
                                       {"purpose": "personalised_ads", "status": "denied"}],
            "contact": {"email": f"{ref}@mail.example"}, "evidence": {"ip": "203.0.113.24", "user_agent": "UA"}, **extra}
