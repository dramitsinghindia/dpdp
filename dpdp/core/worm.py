"""Write-once export of signed audit checkpoints to S3-compatible storage with Object Lock
(MinIO in compliance mode on-prem, or AWS S3). Configure:

  DPDP_WORM_BUCKET (enables export), DPDP_WORM_ENDPOINT (e.g. https://minio.internal:9000),
  DPDP_WORM_RETAIN_DAYS (default 400, i.e. more than the 1-year Rule 6 minimum), DPDP_WORM_MODE
  (COMPLIANCE | GOVERNANCE), AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_DEFAULT_REGION.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from dpdp.core import crypto

_client = None


def enabled() -> bool:
    return bool(os.environ.get("DPDP_WORM_BUCKET"))


def client():
    global _client
    if _client is None:
        import boto3
        _client = boto3.client("s3", endpoint_url=os.environ.get("DPDP_WORM_ENDPOINT") or None)
    return _client


def set_client(c) -> None:
    global _client
    _client = c


def export_checkpoint(cur, tenant_id, cp: dict) -> dict:
    """Upload one checkpoint plus the row hashes it covers, locked until retain_until."""
    bucket = os.environ["DPDP_WORM_BUCKET"]
    days = int(os.environ.get("DPDP_WORM_RETAIN_DAYS", "400"))
    retain_until = datetime.now(timezone.utc) + timedelta(days=days)
    leaves = cur.execute("""SELECT seq, encode(row_hash,'hex') AS h FROM audit.events WHERE tenant_id=%s
                            AND seq BETWEEN %s AND %s ORDER BY seq""",
                         (tenant_id, cp["from_seq"], cp["to_seq"])).fetchall()
    doc = {"tenant_id": str(tenant_id), **cp, "public_key_pem": crypto.public_key_pem(),
           "leaves": [[r["seq"], r["h"]] for r in leaves], "exported_at": datetime.now(timezone.utc).isoformat()}
    key = f"audit/{tenant_id}/{datetime.now(timezone.utc):%Y/%m/%d}/checkpoint-{cp['to_seq']:012d}.json"
    resp = client().put_object(Bucket=bucket, Key=key, Body=crypto.canonical_json(doc), ContentType="application/json",
                               ObjectLockMode=os.environ.get("DPDP_WORM_MODE", "COMPLIANCE"),
                               ObjectLockRetainUntilDate=retain_until)
    cur.execute("""INSERT INTO audit.worm_exports (tenant_id, to_seq, bucket, object_key, version_id, retain_until)
                   VALUES (%s,%s,%s,%s,%s,%s)""", (tenant_id, cp["to_seq"], bucket, key, resp.get("VersionId"), retain_until))
    return {"bucket": bucket, "key": key, "version_id": resp.get("VersionId"), "retain_until": retain_until.isoformat()}
