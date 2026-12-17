#!/usr/bin/env python3
"""Prepare a running platform for the browser tests: a fresh tenant with demo data across every law, and one
portal user whose sign-in code lands in the file outbox (DPDP_OUTBOX_DIR).

    DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp python scripts/e2e_setup.py --platform http://localhost:8092 --out state.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402
from seed_demo import Client, seed, seed_all_laws  # noqa: E402

from dpdp.modules.admin import create_tenant  # noqa: E402

PORTAL_EMAIL = "e2e.portal@example.com"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", default="http://localhost:8092")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    slug = f"e2e{uuid.uuid4().hex[:8]}"
    with psycopg.connect(os.environ["DPDP_OWNER_DSN"], row_factory=dict_row) as conn, conn.cursor() as cur:
        _, key = create_tenant(cur, slug=slug, legal_name="E2E Demo Retail Pvt Ltd",
                               dpo_contact={"name": "DPO", "email": f"dpo@{slug}.example", "phone": "+91-80-1111-2222"})
    api = Client(a.platform, key)
    out = seed_all_laws(api, seed(api, customers=36))
    api.post("/v1/consent", {"principal_ref": "e2e_portal_user", "locale": "en-IN", "occurred_at": "2026-12-01T10:00:00Z",
                             "notice": {"code": "web_signup", "version": 1, "content_hash": out["content_hash"]},
                             "decisions": [{"purpose": "order_fulfilment", "status": "granted"},
                                           {"purpose": "marketing_email", "status": "granted"}],
                             "contact": {"email": PORTAL_EMAIL}, "evidence": {"demo": True}})
    Path(a.out).write_text(json.dumps({"key": key, "slug": slug, "email": PORTAL_EMAIL, "incident": out["cyber_incident"]}))
    print(f"tenant {slug} ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
