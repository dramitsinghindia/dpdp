"""PII classifiers for Indian identifiers and a PostgreSQL discovery connector.

Connectors run inside the network zone of the target system with read-only credentials and send
back only metadata: locator, PII type, match count, confidence and a hash of one sample. Raw values
never leave the connector.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# --- Verhoeff checksum (Aadhaar) --------------------------------------------------------
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


@dataclass(frozen=True)
class Rule:
    pii_type: str
    category: str
    pattern: re.Pattern
    validator: object = None
    confidence: float = 0.9


RULES = [
    Rule("aadhaar", "government_id", re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"),
         lambda m: verhoeff_ok(re.sub(r"\D", "", m)), 0.97),
    Rule("pan", "government_id", re.compile(r"\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z]\b"), None, 0.95),
    Rule("gstin", "business_id", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), None, 0.95),
    Rule("passport_in", "government_id", re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b"), None, 0.6),
    Rule("voter_id", "government_id", re.compile(r"\b[A-Z]{3}\d{7}\b"), None, 0.6),
    Rule("mobile_in", "contact", re.compile(r"(?<!\d)(?:\+91[ -]?|0)?[6-9]\d{9}(?!\d)"), None, 0.85),
    Rule("email", "contact", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None, 0.98),
    Rule("upi_vpa", "financial", re.compile(r"\b[\w.\-]{2,256}@(?:ok\w+|ybl|paytm|upi|ibl|axl|apl|ptyes|ptsbi)\b"), None, 0.9),
    Rule("ifsc", "financial", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None, 0.9),
    Rule("card_number", "financial", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), "luhn", 0.9),
    Rule("pincode", "address", re.compile(r"(?<!\d)[1-9]\d{5}(?!\d)"), None, 0.3),
    Rule("dob", "demographic", re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])[/-](?:0?[1-9]|1[0-2])[/-](?:19|20)\d{2}\b"), None, 0.5),
]

COLUMN_HINTS = {
    "aadhaar": ("aadhaar", "aadhar", "uid"), "pan": ("pan", "pan_no", "pan_number"), "mobile_in": ("mobile", "phone", "msisdn"),
    "email": ("email", "e_mail"), "dob": ("dob", "date_of_birth", "birth"), "name": ("name", "first_name", "last_name", "full_name"),
    "address": ("address", "addr", "street", "city"), "health": ("diagnosis", "icd", "prescription", "blood_group"),
    "biometric": ("fingerprint", "face_template", "iris"),
}


def luhn_ok(num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", num)]
    if len(digits) < 13:
        return False
    s = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        s += d
    return s % 10 == 0


def classify_value(value: str) -> list[tuple[str, str, float]]:
    found = []
    for r in RULES:
        for m in r.pattern.finditer(value):
            txt = m.group(0)
            if r.validator == "luhn" and not luhn_ok(txt):
                continue
            if callable(r.validator) and not r.validator(txt):
                continue
            found.append((r.pii_type, r.category, r.confidence))
            break
    return found


def classify_column(name: str, samples: list[str]) -> list[dict]:
    """Combine value matches with column-name hints. Returns [{pii_type, category, match_count, confidence}]."""
    counts: dict[str, dict] = {}
    for v in samples:
        if v is None:
            continue
        for t, cat, conf in classify_value(str(v)):
            c = counts.setdefault(t, {"pii_type": t, "category": cat, "match_count": 0, "confidence": conf})
            c["match_count"] += 1
    lname = name.lower()
    tokens = set(re.split(r"[^a-z0-9]+", lname)) | {lname}
    for t, hints in COLUMN_HINTS.items():
        if any(h in tokens for h in hints):
            c = counts.setdefault(t, {"pii_type": t, "category": t if t in ("health", "biometric", "address") else
                                      "identity" if t == "name" else "contact", "match_count": 0, "confidence": 0.5})
            c["confidence"] = min(0.99, c["confidence"] + 0.2)
    texts = [str(v) for v in samples if v is not None]
    if texts and sum(len(t) for t in texts) / len(texts) >= 40 and sum(" " in t for t in texts) / len(texts) > 0.5:
        # Free-text column (notes, tickets, chat transcripts): look for names, addresses, health and bank details.
        for t in texts:
            for ptype in {e["pii_type"] for e in classify_text(t) if e["pii_type"] in FREE_TEXT_TYPES}:
                cat = FREE_TEXT_TYPES[ptype]
                c = counts.setdefault(ptype, {"pii_type": ptype, "category": cat, "match_count": 0, "confidence": 0.75})
                c["match_count"] += 1
    n = max(1, len(texts))
    out = []
    for c in counts.values():
        ratio = c["match_count"] / n
        if c["match_count"] and ratio < 0.2 and c["confidence"] < 0.9:
            continue  # sparse weak matches are noise
        c["confidence"] = round(min(0.99, c["confidence"] * (0.5 + ratio / 2) if c["match_count"] else c["confidence"]), 3)
        out.append(c)
    return out


def scan_postgres(dsn: str, sample_rows: int = 200, schemas: tuple[str, ...] = ("public",)) -> list[dict]:
    """Read-only scan of text-like columns. Returns findings with no raw values."""
    import hashlib

    import psycopg
    import psycopg.sql
    findings = []
    with psycopg.connect(dsn) as conn:
        conn.read_only = True
        cols = conn.execute("""SELECT table_schema, table_name, column_name FROM information_schema.columns
                               WHERE table_schema = ANY(%s) AND data_type IN ('text','character varying','character','date','bigint','numeric')
                               ORDER BY 1,2,3""", (list(schemas),)).fetchall()
        for schema, table, column in cols:
            rows = conn.execute(psycopg.sql.SQL("SELECT {c}::text FROM {s}.{t} WHERE {c} IS NOT NULL LIMIT %s").format(
                c=psycopg.sql.Identifier(column), s=psycopg.sql.Identifier(schema), t=psycopg.sql.Identifier(table)),
                (sample_rows,)).fetchall()
            samples = [r[0] for r in rows]
            for f in classify_column(column, samples):
                f.update({"locator": f"{schema}.{table}.{column}",
                          "sample_hash": hashlib.sha256(samples[0].encode()).hexdigest() if samples else None})
                findings.append(f)
    return findings


# ---------------------------------------------------------------- more connectors
def _hash(v) -> str:
    import hashlib
    return hashlib.sha256(str(v).encode()).hexdigest()


def _flatten(doc, prefix=""):
    """Yield (dotted_path, scalar) pairs from nested JSON-like documents."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k == "_id":
                continue
            yield from _flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(doc, list):
        for v in doc[:20]:
            yield from _flatten(v, f"{prefix}[]")
    elif doc is not None:
        yield prefix, doc


def _findings_from_columns(columns: dict[str, list], locator_prefix: str) -> list[dict]:
    out = []
    for col, samples in columns.items():
        for f in classify_column(col.split(".")[-1].replace("[]", ""), [str(s) for s in samples]):
            f.update({"locator": f"{locator_prefix}{col}", "sample_hash": _hash(samples[0]) if samples else None})
            out.append(f)
    return out


def scan_mongodb(uri: str, sample_docs: int = 200, databases: tuple[str, ...] | None = None) -> list[dict]:
    """Samples documents with $sample per collection (read-only user recommended)."""
    from pymongo import MongoClient
    client: Any = MongoClient(uri, readPreference="secondaryPreferred", serverSelectionTimeoutMS=5000)
    findings = []
    for dbname in databases or [d for d in client.list_database_names() if d not in ("admin", "local", "config")]:
        db = client[dbname]
        for coll in db.list_collection_names():
            cols: dict[str, list] = {}
            for doc in db[coll].aggregate([{"$sample": {"size": sample_docs}}]):
                for path, val in _flatten(doc):
                    cols.setdefault(path, []).append(val)
            findings += _findings_from_columns(cols, f"{dbname}.{coll}.")
    return findings


def scan_s3(bucket: str, prefix: str = "", max_objects: int = 200, max_bytes: int = 256_000, s3=None,
            endpoint_url: str | None = None) -> list[dict]:
    """Reads the head of CSV, JSON/NDJSON and text objects. Findings are aggregated per prefix (folder)."""
    import csv
    import io
    import json as _json
    if s3 is None:
        import boto3
        s3 = boto3.client("s3", endpoint_url=endpoint_url)
    per_prefix: dict[str, dict[str, list]] = {}
    seen = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if seen >= max_objects:
                break
            key = obj["Key"]
            folder = key.rsplit("/", 1)[0] + "/" if "/" in key else ""
            ext = key.lower().rsplit(".", 1)[-1]
            if ext not in ("csv", "json", "ndjson", "jsonl", "txt", "log", "tsv"):
                continue
            seen += 1
            body = s3.get_object(Bucket=bucket, Key=key, Range=f"bytes=0-{max_bytes}")["Body"].read().decode(errors="ignore")
            cols = per_prefix.setdefault(folder, {})
            if ext in ("csv", "tsv"):
                rows = list(csv.DictReader(io.StringIO(body), delimiter="\t" if ext == "tsv" else ","))[:200]
                for r in rows:
                    for k, v in r.items():
                        if k and v:
                            cols.setdefault(k, []).append(v)
            elif ext in ("json", "ndjson", "jsonl"):
                lines = body.splitlines() if ext != "json" else [body]
                for line in lines[:200]:
                    try:
                        doc = _json.loads(line)
                    except ValueError:
                        continue
                    for path, val in _flatten(doc):
                        cols.setdefault(path, []).append(val)
            else:
                cols.setdefault("(text)", []).extend(body.splitlines()[:200])
    findings = []
    for folder, cols in per_prefix.items():
        findings += _findings_from_columns(cols, f"s3://{bucket}/{folder}#")
    return findings


def scan_csv_export(path: str, system_name: str = "export") -> list[dict]:
    """HR / CRM tools that only offer exports (Workday, SuccessFactors, Zoho, Salesforce reports)."""
    import csv
    cols: dict[str, list] = {}
    with open(path, newline="", encoding="utf-8", errors="ignore") as f:
        for i, r in enumerate(csv.DictReader(f)):
            if i >= 500:
                break
            for k, v in r.items():
                if k and v:
                    cols.setdefault(k, []).append(v)
    return _findings_from_columns(cols, f"{system_name}:")


def scan_rest(url: str, headers: dict | None = None, records_path: str = "", max_records: int = 200) -> list[dict]:
    """HR / CRM tools with a JSON API (e.g. a Salesforce SOQL endpoint, Zoho, Freshworks, a Workday RaaS report).
    `records_path` is a dotted path to the list of records in the response."""
    import json as _json

    from dpdp.core import net
    with net.request(url, headers=headers or {}, timeout=20) as r:
        data = _json.loads(r.read())
    for part in [p for p in records_path.split(".") if p]:
        data = data[part]
    cols: dict[str, list] = {}
    for rec in (data if isinstance(data, list) else [data])[:max_records]:
        for path, val in _flatten(rec):
            cols.setdefault(path, []).append(val)
    return _findings_from_columns(cols, f"{url.split('?')[0]}#")



# ================================================================ free text
# Heuristic, dependency-free detection of personal data in unstructured text (support tickets, call notes, chat
# logs, free-text form fields). If spaCy and a model are installed and DPDP_NER_MODEL names the model, its PERSON
# and location entities are added. Use the findings to map data and to redact, never as proof of absence.

FREE_TEXT_TYPES = {"person_name": "identity", "postal_address": "address", "health_info": "health",
                   "bank_account": "financial"}

_NAME = r"(?:[A-Z]\.?\s+){0,2}[A-Z][a-z]+(?:\s+[A-Z]\.?(?![a-z]))?(?:\s+[A-Z][a-z]+){0,3}"
_TEXT_RULES = [
    ("person_name", 0.85, re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Dr|Shri|Smt|Sri|Kumari|Km|Prof)\.?\s+(" + _NAME + r")")),
    ("person_name", 0.8, re.compile(r"\b(?:[Mm]y name is|[Nn]ame\s*[:\-])\s*(" + _NAME + r")")),
    ("person_name", 0.8, re.compile(r"\b(?:S/[Oo]|D/[Oo]|W/[Oo]|C/[Oo])\.?\s+(" + _NAME + r")")),
    ("bank_account", 0.85, re.compile(r"\b(?:[Aa]/[Cc]|[Aa]ccount|[Aa]cct)\.?\s*(?:[Nn]o\.?|[Nn]umber|#)?\s*[:\-]?\s*(\d{9,18})\b")),
    ("postal_address", 0.8, re.compile(
        r"\b((?:[Hh]ouse|H\.?\s?[Nn]o|[Ff]lat|[Pp]lot|[Dd]oor|[Ss]hop|#)\s*[\w/\-., ]{0,15}\d[\w/\-]*,?[^.\n]{0,120}?"
        r"(?<!\d)[1-9]\d{2}\s?\d{3}(?!\d))")),
]
_HEALTH = re.compile(r"\b(diagnos(?:ed|is)|HIV|AIDS|diabet(?:es|ic)|cancer|tumou?r|tuberculosis|\bTB\b|pregnan(?:t|cy)|"
                     r"prescri(?:bed|ption)|blood group|depression|anxiety disorder|schizophrenia|dialysis|"
                     r"chemotherapy|hepatitis|epilep(?:sy|tic)|disabilit(?:y|ies)|surgery|ICU|medical report)\b",
                     re.IGNORECASE)


def classify_text(text: str, max_len: int = 100_000) -> list[dict]:
    """Return entity spans [{pii_type, category, start, end, confidence}] found in free text."""
    text = text[:max_len]
    spans: list[dict] = []
    for r in RULES:
        if r.pii_type in ("pincode", "dob") and len(text) > 40:
            continue  # too noisy inside prose; addresses and dates are handled by context rules
        for m in r.pattern.finditer(text):
            txt = m.group(0)
            if r.validator == "luhn" and not luhn_ok(txt):
                continue
            if callable(r.validator) and not r.validator(txt):
                continue
            spans.append({"pii_type": r.pii_type, "category": r.category, "start": m.start(), "end": m.end(),
                          "confidence": r.confidence})
    for ptype, conf, rx in _TEXT_RULES:
        for m in rx.finditer(text):
            spans.append({"pii_type": ptype, "category": FREE_TEXT_TYPES[ptype], "start": m.start(1), "end": m.end(1),
                          "confidence": conf})
    for m in _HEALTH.finditer(text):
        # the condition phrase: the keyword and what follows it up to the next punctuation (at most 40 characters)
        tail = re.search(r"[.,;:\n()]", text[m.end():m.end() + 40])
        start, end = m.start(), m.end() + (tail.start() if tail else min(40, len(text) - m.end()))
        spans.append({"pii_type": "health_info", "category": "health", "start": start, "end": end, "confidence": 0.7})
    spans.extend(_ner_spans(text))
    # drop spans fully inside a higher-or-equal confidence span of another type, and exact duplicates
    spans.sort(key=lambda e: (e["start"], -(e["end"] - e["start"])))
    out: list[dict] = []
    seen = set()
    for e in spans:
        key = (e["pii_type"], e["start"], e["end"])
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


def redact(text: str, spans: list[dict] | None = None) -> str:
    """Replace each detected span with [TYPE]. Overlapping spans are merged."""
    spans = sorted(spans if spans is not None else classify_text(text), key=lambda e: e["start"])
    merged: list[list] = []
    for e in spans:
        if merged and e["start"] <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e["end"])
            if e["pii_type"] not in merged[-1][2]:
                merged[-1][2].append(e["pii_type"])
        else:
            merged.append([e["start"], e["end"], [e["pii_type"]]])
    out, pos = [], 0
    for start, end, types in merged:
        out.append(text[pos:start])
        out.append("[" + "/".join(t.upper() for t in types) + "]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


_nlp = None


def _ner_spans(text: str) -> list[dict]:
    import os
    model = os.environ.get("DPDP_NER_MODEL")
    if not model:
        return []
    global _nlp  # noqa: PLW0603
    if _nlp is None:
        try:
            import spacy  # type: ignore
            _nlp = spacy.load(model)
        except Exception:  # noqa: BLE001 - optional dependency
            _nlp = False
    if not _nlp:
        return []
    out = []
    for ent in _nlp(text).ents:
        if ent.label_ == "PERSON":
            out.append({"pii_type": "person_name", "category": "identity", "start": ent.start_char, "end": ent.end_char,
                        "confidence": 0.75})
        elif ent.label_ in ("GPE", "LOC", "FAC"):
            out.append({"pii_type": "location", "category": "location", "start": ent.start_char, "end": ent.end_char,
                        "confidence": 0.5})
    return out
