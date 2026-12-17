#!/usr/bin/env python3
"""Independent verifier for a DPDP audit export (GET /v1/audit/export?include_events=true).

Needs only Python 3.11+ and the `cryptography` package. It does not talk to the platform, so an auditor can run it
on their own machine:

    python verify_audit_export.py bundle.json --pubkey fiduciary-signing-key.pem [--pubkey older-key.pem]

Checks, in order:
  1. The bundle signature, against the public key(s) you pin with --pubkey (obtained from the Data Fiduciary out of
     band). Without --pubkey the key embedded in the bundle is used and the report says so.
  2. The SHA-256 stated in the bundle.
  3. The audit hash chain: gapless sequence, each prev_hash equals the previous row_hash, and every row_hash
     recomputes from the event's fields.
  4. Every signed checkpoint: the Merkle root recomputed from the row hashes in its range, and its signature.

Exit code 0 when everything verifies, 1 otherwise. Prints a JSON report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

HASHED_FIELDS = ("tenant_id", "seq", "occurred_at", "actor_type", "actor_id", "action", "resource", "outcome",
                 "purpose_code", "details")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    level = [sha256(b"\x00" + leaf) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def verify_sig(keys, data: bytes, sig_hex: str) -> bool:
    for k in keys:
        try:
            k.verify(bytes.fromhex(sig_hex), data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def verify(doc: dict, pinned: list) -> dict:
    report: dict = {"checks": {}, "errors": []}
    bundle = doc["bundle"]
    keys = pinned or [load_pem_public_key(doc["public_key_pem"].encode())]
    report["key_source"] = "pinned" if pinned else "embedded in bundle (pin the key with --pubkey for an independent check)"
    payload = canonical(bundle)
    report["checks"]["bundle_signature"] = verify_sig(keys, payload, doc["signature"])
    report["checks"]["bundle_sha256"] = sha256(payload).hex() == doc["sha256"]

    events = bundle.get("audit_events")
    if events is None:
        report["errors"].append("bundle has no audit_events; export with include_events=true")
        report["checks"]["chain"] = False
        report["checks"]["checkpoints"] = False
        report["valid"] = False
        return report
    prev = b"\x00" * 32
    by_seq: dict[int, bytes] = {}
    chain_ok = True
    for i, ev in enumerate(events, start=1):
        if ev["seq"] != i:
            report["errors"].append(f"gap: expected seq {i}, found {ev['seq']}")
            chain_ok = False
            break
        if bytes.fromhex(ev["prev_hash"]) != prev:
            report["errors"].append(f"seq {i}: prev_hash does not match the previous event")
            chain_ok = False
            break
        row = {k: ev[k] for k in HASHED_FIELDS}
        h = sha256(prev + canonical(row))
        if h.hex() != ev["row_hash"]:
            report["errors"].append(f"seq {i}: row_hash does not recompute (event altered)")
            chain_ok = False
            break
        by_seq[i] = h
        prev = h
    report["checks"]["chain"] = chain_ok
    report["events"] = len(events)

    cps = bundle.get("audit_checkpoints") or []
    cp_ok = True
    tenant = events[0]["tenant_id"] if events else None
    for cp in cps:
        leaves = [by_seq.get(s) for s in range(cp["from_seq"], cp["to_seq"] + 1)]
        if any(leaf is None for leaf in leaves):
            report["errors"].append(f"checkpoint {cp['from_seq']}-{cp['to_seq']}: events missing from export")
            cp_ok = False
            continue
        root = merkle_root(leaves)
        if root.hex() != cp["merkle_root"]:
            report["errors"].append(f"checkpoint {cp['from_seq']}-{cp['to_seq']}: Merkle root mismatch")
            cp_ok = False
            continue
        msg = canonical({"tenant_id": tenant, "from_seq": cp["from_seq"], "to_seq": cp["to_seq"],
                         "merkle_root": cp["merkle_root"]})
        if not verify_sig(keys, msg, cp["signature"]):
            report["errors"].append(f"checkpoint {cp['from_seq']}-{cp['to_seq']}: bad signature ({cp['key_id']})")
            cp_ok = False
    covered = max((cp["to_seq"] for cp in cps), default=0)
    report["checks"]["checkpoints"] = cp_ok
    report["checkpoints"] = len(cps)
    report["events_after_last_checkpoint"] = max(0, len(events) - covered)
    report["valid"] = all(report["checks"].values())
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bundle")
    ap.add_argument("--pubkey", action="append", default=[], help="PEM public key to trust (repeatable)")
    a = ap.parse_args()
    with open(a.bundle, encoding="utf-8") as f:
        doc = json.load(f)
    keys = []
    for p in a.pubkey:
        with open(p, "rb") as f:
            keys.append(load_pem_public_key(f.read()))
    report = verify(doc, keys)
    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
