"""Discovery connector runner. Runs inside the target's network zone and pushes metadata-only findings.

  python scripts/scan.py --platform https://privacy.example.in --api-key $KEY --system crm-db \
      postgres "postgresql://readonly@crm-db/crm"
  python scripts/scan.py ... --system mongo-app mongodb "mongodb://reader@mongo/?authSource=admin"
  python scripts/scan.py ... --system datalake s3 my-bucket --prefix exports/ [--endpoint https://minio:9000]
  python scripts/scan.py ... --system hr-workday csv /exports/workers.csv
  python scripts/scan.py ... --system crm-zoho rest "https://crm.internal/api/contacts" --header "Authorization: Bearer x" --records-path data
  add --dry-run to print findings instead of sending them
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dpdp.modules import discovery  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", required=False)
    ap.add_argument("--api-key", required=False)
    ap.add_argument("--system", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("kind", choices=["postgres", "mongodb", "s3", "csv", "rest"])
    ap.add_argument("target")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--endpoint")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--records-path", default="")
    a = ap.parse_args()
    if a.kind == "postgres":
        f = discovery.scan_postgres(a.target)
    elif a.kind == "mongodb":
        f = discovery.scan_mongodb(a.target)
    elif a.kind == "s3":
        f = discovery.scan_s3(a.target, a.prefix, endpoint_url=a.endpoint)
    elif a.kind == "csv":
        f = discovery.scan_csv_export(a.target, a.system)
    else:
        f = discovery.scan_rest(a.target, dict(h.split(":", 1) for h in a.header), a.records_path)
    if a.dry_run or not a.platform:
        print(json.dumps(f, indent=2))
        return
    body = json.dumps({"system_code": a.system, "scan_run_id": str(uuid.uuid4()), "findings": f}).encode()
    if not a.platform.startswith(("https://", "http://")):
        sys.exit("--platform must be an http(s) URL")
    req = urllib.request.Request(  # noqa: S310 - scheme checked above
        f"{a.platform.rstrip('/')}/v1/inventory/scan-findings", data=body, method="POST",
        headers={"Authorization": f"Bearer {a.api_key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # nosec B310
        print(r.read().decode())


if __name__ == "__main__":
    main()
