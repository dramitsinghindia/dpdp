#!/usr/bin/env python3
"""Run a fairness test on an algorithm's outcomes without sending individual records anywhere.

Reads a CSV of predictions (one row per person), aggregates counts per group locally, and posts only the counts to
POST /v1/algorithms/{name}/fairness-tests.

    python scripts/fairness_check.py predictions.csv --algorithm credit-limit-v3 --attribute gender \
        --group-col gender --pred-col approved --label-col repaid --dataset loans-holdout-2027Q1 \
        --platform https://privacy.example.in --api-key $KEY [--dry-run]
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.parse
import urllib.request


def aggregate(rows, group_col: str, pred_col: str, label_col: str | None, positive: str) -> dict:
    groups: dict[str, dict] = {}
    for r in rows:
        g = (r.get(group_col) or "").strip() or "(blank)"
        c = groups.setdefault(g, {"n": 0, "predicted_positive": 0, **({"actual_positive": 0, "true_positive": 0,
                                                                         "false_positive": 0} if label_col else {})})
        pred = str(r[pred_col]).strip() == positive
        c["n"] += 1
        c["predicted_positive"] += pred
        if label_col:
            actual = str(r[label_col]).strip() == positive
            c["actual_positive"] += actual
            c["true_positive"] += pred and actual
            c["false_positive"] += pred and not actual
    return groups


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--algorithm", required=True)
    ap.add_argument("--attribute", required=True, help="protected attribute name, e.g. gender")
    ap.add_argument("--group-col", required=True)
    ap.add_argument("--pred-col", required=True)
    ap.add_argument("--label-col")
    ap.add_argument("--positive", default="1")
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--platform", default="http://localhost:8000")
    ap.add_argument("--api-key")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    with open(a.csv, newline="", encoding="utf-8") as f:
        groups = aggregate(csv.DictReader(f), a.group_col, a.pred_col, a.label_col, a.positive)
    body = {"dataset_ref": a.dataset, "protected_attribute": a.attribute, "groups": groups}
    if a.dry_run or not a.api_key:
        print(json.dumps(body, indent=2))
        return 0
    if not a.platform.startswith(("https://", "http://")):
        sys.exit("--platform must be an http(s) URL")
    url = f"{a.platform.rstrip('/')}/v1/algorithms/{urllib.parse.quote(a.algorithm, safe='')}/fairness-tests"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",  # noqa: S310
                                 headers={"Authorization": f"Bearer {a.api_key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310  # nosec B310
        res = json.loads(r.read())
    print(json.dumps({"passed": res["passed"], "summary": res["metrics"]["summary"], "checks": res["metrics"]["checks"]},
                     indent=2))
    return 0 if res["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
