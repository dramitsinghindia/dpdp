#!/usr/bin/env python3
"""Make sure erased people stay erased after a backup restore.

1. A connected system (CRM, billing, data warehouse) was restored from a backup taken at T:

       python scripts/replay_erasures.py system --platform https://privacy.example.in --api-key $KEY \\
           --system crm-db --since 2027-03-01T00:00:00+05:30 > to_erase.ndjson

   Prints one JSON line per principal token erased in that system since T. The system's owner deletes those rows
   again before the restored copy takes traffic, then confirms with the same erasure receipts as usual.

2. The platform's own database was restored. Keep a daily copy of the journal outside the database
   (`python scripts/replay_erasures.py export ... > journal-YYYYMMDD.ndjson`, stored with your backups or the WORM
   bucket). After the restore, before starting the API, re-apply it:

       DPDP_OWNER_DSN=postgresql://... python scripts/replay_erasures.py platform --tenant-slug acme journal-*.ndjson

   Every principal in the journal is crypto-shredded again if the restore brought their identity back.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request


def fetch(platform: str, key: str, since: str | None, system: str | None) -> list[dict]:
    if not platform.startswith(("https://", "http://")):
        sys.exit("--platform must be an http(s) URL")
    q = urllib.parse.urlencode({k: v for k, v in {"since": since, "system": system}.items() if v})
    req = urllib.request.Request(f"{platform.rstrip('/')}/v1/erasure/journal?{q}",  # noqa: S310 - scheme checked
                                 headers={"Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310  # nosec B310
        return json.loads(r.read())


SHRED = """UPDATE identity.principals
              SET ref_ciphertext='\\x00', contact_ciphertext=NULL, date_of_birth=NULL, email_hash=NULL, mobile_hash=NULL,
                  ref_hash=decode(md5(random()::text) || md5(random()::text), 'hex'), erased_at=coalesce(erased_at, %s)
            WHERE tenant_id=%s AND principal_token=%s AND (erased_at IS NULL OR ref_ciphertext <> '\\x00')"""


def replay_platform(owner_dsn: str, slug: str, files: list[str]) -> dict:
    import psycopg
    tokens: dict[str, str] = {}
    for f in files:
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    e = json.loads(line)
                    tokens.setdefault(e["principal_token"], e["executed_at"])
    reshredded = 0
    with psycopg.connect(owner_dsn) as conn:
        tid = conn.execute("SELECT tenant_id FROM core.tenants WHERE slug=%s", (slug,)).fetchone()
        if not tid:
            sys.exit(f"unknown tenant {slug}")
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tid[0]),))
        for token, at in tokens.items():
            reshredded += conn.execute(SHRED, (at, tid[0], token)).rowcount
    return {"journal_entries": len(tokens), "re_shredded": reshredded}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("system", "export"):
        p = sub.add_parser(name)
        p.add_argument("--platform", required=True)
        p.add_argument("--api-key", default=os.environ.get("DPDP_API_KEY"))
        p.add_argument("--since")
        if name == "system":
            p.add_argument("--system", required=True)
    p = sub.add_parser("platform")
    p.add_argument("--tenant-slug", required=True)
    p.add_argument("journal", nargs="+")
    a = ap.parse_args()
    if a.cmd in ("system", "export"):
        if not a.api_key:
            sys.exit("--api-key or DPDP_API_KEY is required")
        for e in fetch(a.platform, a.api_key, a.since, getattr(a, "system", None)):
            print(json.dumps(e))
        return 0
    dsn = os.environ.get("DPDP_OWNER_DSN")
    if not dsn:
        sys.exit("DPDP_OWNER_DSN is required")
    print(json.dumps(replay_platform(dsn, a.tenant_slug, a.journal)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
