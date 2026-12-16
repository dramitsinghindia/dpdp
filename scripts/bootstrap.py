"""Create a tenant (Data Fiduciary) and print its first admin API key.

    DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp python scripts/bootstrap.py \
        --slug acme --name "Acme Retail Pvt Ltd" --dpo-email dpo@acme.example --dpo-phone "+91-80-0000-0000"
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402

from dpdp.modules.admin import create_tenant  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slug", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--dpo-name", default="Data Protection Officer")
    ap.add_argument("--dpo-email", required=True)
    ap.add_argument("--dpo-phone", default="")
    ap.add_argument("--sdf", action="store_true")
    a = ap.parse_args()
    with psycopg.connect(os.environ["DPDP_OWNER_DSN"], row_factory=dict_row) as conn, conn.cursor() as cur:
        t, key = create_tenant(cur, slug=a.slug, legal_name=a.name, is_sdf=a.sdf,
                               dpo_contact={"name": a.dpo_name, "email": a.dpo_email, "phone": a.dpo_phone})
    print(f"tenant_id={t['tenant_id']}\nslug={t['slug']}\nadmin_api_key={key}\n(store the key now; it is not shown again)")


if __name__ == "__main__":
    main()
