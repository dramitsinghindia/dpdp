"""Vendor / Data Processor governance and Data Discovery, Mapping and RoPA."""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from dpdp.config import settings
from dpdp.core import audit, crypto, db
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import discovery

router = APIRouter(tags=["vendors", "inventory"])

REQUIRED_DPA_CLAUSES = ("security_measures", "breach_notice_hours", "erasure_on_instruction", "audit_rights",
                        "subprocessor_approval", "cross_border_restricted")


# ============================================================== processors
class ProcessorIn(BaseModel):
    code: str
    legal_name: str
    processing_locations: list[str] = ["IN"]
    certifications: list[str] = []
    subscriber_code: str | None = Field(None, description="Webhook subscriber that receives consent/erasure events")
    erasure_sla_days: int = 7
    breach_notice_hours: int = 24


@router.post("/v1/processors", status_code=201)
def create_processor(body: ProcessorIn, caller: Caller = Depends(require("vendor:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        sub = None
        if body.subscriber_code:
            s = cur.execute("SELECT subscriber_id FROM core.subscribers WHERE tenant_id=%s AND code=%s",
                            (caller.tenant_id, body.subscriber_code)).fetchone()
            if not s:
                raise Problem(404, "subscriber_not_found")
            sub = s["subscriber_id"]
        row = cur.execute(
            """INSERT INTO vendor.processors (tenant_id, code, legal_name, processing_locations, certifications, subscriber_id,
                                              erasure_sla, breach_notice_sla, status)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'onboarding') RETURNING *""",
            (caller.tenant_id, body.code, body.legal_name, body.processing_locations, body.certifications, sub,
             timedelta(days=body.erasure_sla_days), timedelta(hours=body.breach_notice_hours))).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="processor.create",
                     resource=f"processor:{body.code}")
    return row


class DpaIn(BaseModel):
    version: str
    effective_from: date
    expires_on: date | None = None
    clauses: dict
    document_ref: str | None = None


@router.post("/v1/processors/{code}/dpas", status_code=201)
def add_dpa(code: str, body: DpaIn, caller: Caller = Depends(require("vendor:admin"))):
    missing = [c for c in REQUIRED_DPA_CLAUSES if not body.clauses.get(c)]
    with db.tx(caller.tenant_id, caller.actor) as cur:
        p = cur.execute("SELECT * FROM vendor.processors WHERE tenant_id=%s AND code=%s", (caller.tenant_id, code)).fetchone()
        if not p:
            raise Problem(404, "processor_not_found")
        row = cur.execute("""INSERT INTO vendor.dpas (tenant_id, processor_id, version, effective_from, expires_on, clauses,
                                                      document_ref) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (caller.tenant_id, p["processor_id"], body.version, body.effective_from, body.expires_on,
                           json.dumps(body.clauses), body.document_ref)).fetchone()
        if not missing and p["status"] == "onboarding":
            cur.execute("UPDATE vendor.processors SET status='active' WHERE processor_id=%s", (p["processor_id"],))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="dpa.add",
                     resource=f"processor:{code}", details={"version": body.version, "missing_clauses": missing})
    return {**row, "missing_clauses": missing, "compliant": not missing}


class AttestationCampaignIn(BaseModel):
    campaign: str
    due_on: date
    processor_codes: list[str] | None = None


@router.post("/v1/attestations/campaigns", status_code=201)
def start_campaign(body: AttestationCampaignIn, caller: Caller = Depends(require("vendor:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        q = "SELECT processor_id FROM vendor.processors WHERE tenant_id=%s AND status IN ('active','onboarding')"
        params: list = [caller.tenant_id]
        if body.processor_codes:
            q += " AND code = ANY(%s)"
            params.append(body.processor_codes)
        n, links = 0, []
        q = q.replace("SELECT processor_id", "SELECT processor_id, code")
        for p in cur.execute(q, params).fetchall():
            token = secrets.token_urlsafe(32)
            cur.execute("""INSERT INTO vendor.attestations (tenant_id, processor_id, campaign, due_on, access_token_hash,
                                                             token_expires_at)
                           VALUES (%s,%s,%s,%s,%s,%s)""",
                        (caller.tenant_id, p["processor_id"], body.campaign, body.due_on,
                         crypto.sha256(token.encode()), datetime.combine(body.due_on, datetime.min.time(), UTC)
                         + timedelta(days=14)))
            links.append({"processor": p["code"], "url": f"{settings().public_base_url}/ui/vendor/{token}"})
            n += 1
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="attestation.campaign",
                     resource=f"campaign:{body.campaign}", details={"processors": n})
    return {"campaign": body.campaign, "requested": n, "links": links,
            "note": "send each processor its link; links are single-use and expire 14 days after the due date"}


class AttestationAnswerIn(BaseModel):
    answers: dict


@router.post("/v1/attestations/{attestation_id}/submit")
def submit_attestation(attestation_id: uuid.UUID, body: AttestationAnswerIn,
                       caller: Caller = Depends(require("vendor:admin", "vendor:attest"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        a = cur.execute("""UPDATE vendor.attestations SET status='submitted', answers=%s, submitted_at=now()
                           WHERE attestation_id=%s RETURNING *""", (json.dumps(body.answers), attestation_id)).fetchone()
        if not a:
            raise Problem(404, "attestation_not_found")
        failed = [k for k, v in body.answers.items() if v is False]
        delta = 5 * len(failed) - 10
        cur.execute("UPDATE vendor.processors SET risk_score = greatest(0, least(100, risk_score + %s)) WHERE processor_id=%s",
                    (delta, a["processor_id"]))
        audit.record(cur, caller.tenant_id, actor_type="processor", actor_id=caller.actor, action="attestation.submit",
                     resource=f"attestation:{attestation_id}", details={"failed_controls": failed})
    return {"attestation_id": str(attestation_id), "status": "submitted", "failed_controls": failed}


@router.get("/v1/processors")
def list_processors(caller: Caller = Depends(require("vendor:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""SELECT p.code, p.legal_name, p.status, p.risk_score, p.processing_locations,
                                     (SELECT max(expires_on) FROM vendor.dpas d WHERE d.processor_id=p.processor_id) AS dpa_expires_on,
                                     (SELECT count(*) FROM vendor.attestations a WHERE a.processor_id=p.processor_id
                                        AND a.status='requested' AND a.due_on < current_date) AS overdue_attestations
                              FROM vendor.processors p WHERE p.tenant_id=%s ORDER BY p.risk_score DESC""",
                           (caller.tenant_id,)).fetchall()


# ============================================================== inventory
class SystemIn(BaseModel):
    code: str
    kind: str
    owner_team: str
    hosting: Literal["on_prem", "cloud_in", "cloud_outside_in"] = "on_prem"
    processor_code: str | None = None
    subscriber_code: str | None = None


@router.post("/v1/inventory/systems", status_code=201)
def create_system(body: SystemIn, caller: Caller = Depends(require("inventory:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        pid = sid = None
        if body.processor_code:
            r = cur.execute("SELECT processor_id FROM vendor.processors WHERE tenant_id=%s AND code=%s",
                            (caller.tenant_id, body.processor_code)).fetchone()
            pid = r and r["processor_id"]
        if body.subscriber_code:
            r = cur.execute("SELECT subscriber_id FROM core.subscribers WHERE tenant_id=%s AND code=%s",
                            (caller.tenant_id, body.subscriber_code)).fetchone()
            sid = r and r["subscriber_id"]
        row = cur.execute("""INSERT INTO inventory.systems (tenant_id, code, kind, owner_team, hosting, processor_id, subscriber_id)
                             VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                          (caller.tenant_id, body.code, body.kind, body.owner_team, body.hosting, pid, sid)).fetchone()
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="inventory.system.create",
                     resource=f"system:{body.code}")
    return row


class AssetIn(BaseModel):
    system_code: str
    locator: str
    data_category: str
    pii_types: list[str] = []
    purposes: list[str] = []
    is_minor_data: bool = False
    encryption_at_rest: bool | None = None
    masking: str = "none"
    shared_with_processors: list[str] = []


@router.post("/v1/inventory/assets", status_code=201)
def upsert_asset(body: AssetIn, caller: Caller = Depends(require("inventory:admin"))):
    from dpdp.modules.consent import purpose_by_code
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = cur.execute("SELECT system_id FROM inventory.systems WHERE tenant_id=%s AND code=%s", (tid, body.system_code)).fetchone()
        if not s:
            raise Problem(404, "system_not_found")
        a = cur.execute(
            """INSERT INTO inventory.data_assets (tenant_id, system_id, locator, data_category, pii_types, is_minor_data,
                                                  encryption_at_rest, masking, discovered_by)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'manual')
               ON CONFLICT (tenant_id, system_id, locator) DO UPDATE SET data_category=EXCLUDED.data_category,
                 pii_types=EXCLUDED.pii_types, is_minor_data=EXCLUDED.is_minor_data,
                 encryption_at_rest=EXCLUDED.encryption_at_rest, masking=EXCLUDED.masking, last_seen_at=now()
               RETURNING *""",
            (tid, s["system_id"], body.locator, body.data_category, body.pii_types, body.is_minor_data,
             body.encryption_at_rest, body.masking)).fetchone()
        for code in body.purposes:
            cur.execute("INSERT INTO inventory.asset_purposes (tenant_id, asset_id, purpose_id) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                        (tid, a["asset_id"], purpose_by_code(cur, tid, code)["purpose_id"]))
        for pcode in body.shared_with_processors:
            p = cur.execute("SELECT processor_id, processing_locations FROM vendor.processors WHERE tenant_id=%s AND code=%s",
                            (tid, pcode)).fetchone()
            if not p:
                raise Problem(404, "processor_not_found", pcode)
            outside = [c for c in p["processing_locations"] if c != "IN"]
            cur.execute("""INSERT INTO inventory.lineage_edges (tenant_id, from_asset, to_processor_id, transfer_mechanism,
                                                                crosses_border, destination_country)
                           SELECT %s,%s,%s,'api',%s,%s WHERE NOT EXISTS (SELECT 1 FROM inventory.lineage_edges
                             WHERE from_asset=%s AND to_processor_id=%s)""",
                        (tid, a["asset_id"], p["processor_id"], bool(outside), outside[0] if outside else None,
                         a["asset_id"], p["processor_id"]))
        audit.record(cur, tid, actor_type="user", actor_id=caller.actor, action="inventory.asset.upsert",
                     resource=f"asset:{body.system_code}:{body.locator}")
    return a


class FindingsIn(BaseModel):
    system_code: str
    scan_run_id: uuid.UUID
    findings: list[dict] = Field(description="[{locator, pii_type, category, match_count, confidence, sample_hash}]")


@router.post("/v1/inventory/scan-findings", status_code=202)
def ingest_findings(body: FindingsIn, caller: Caller = Depends(require("inventory:admin", "inventory:scan"))):
    """Connectors push metadata-only findings; confident ones auto-create or refresh assets."""
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        s = cur.execute("SELECT system_id FROM inventory.systems WHERE tenant_id=%s AND code=%s", (tid, body.system_code)).fetchone()
        if not s:
            raise Problem(404, "system_not_found")
        created = 0
        for f in body.findings:
            if "value" in f or "sample" in f:
                raise Problem(422, "raw_values_forbidden", "connectors must not send raw values")
            cur.execute("""INSERT INTO inventory.scan_findings (tenant_id, scan_run_id, system_id, locator, pii_type, match_count,
                                                                sample_hash, confidence)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                        (tid, body.scan_run_id, s["system_id"], f["locator"], f["pii_type"], f.get("match_count", 0),
                         bytes.fromhex(f["sample_hash"]) if f.get("sample_hash") else None, f.get("confidence", 0.5)))
            if f.get("confidence", 0) >= 0.8:
                created += cur.execute(
                    """INSERT INTO inventory.data_assets (tenant_id, system_id, locator, data_category, pii_types, discovered_by,
                                                          confidence)
                       VALUES (%s,%s,%s,%s,%s,'scanner',%s)
                       ON CONFLICT (tenant_id, system_id, locator) DO UPDATE
                         SET pii_types = (SELECT array_agg(DISTINCT x) FROM unnest(inventory.data_assets.pii_types || EXCLUDED.pii_types) x),
                             last_seen_at = now()""",
                    (tid, s["system_id"], f["locator"], f.get("category", "unclassified"), [f["pii_type"]],
                     f.get("confidence"))).rowcount
        audit.record(cur, tid, actor_type="service", actor_id=caller.actor, action="inventory.scan.ingest",
                     resource=f"system:{body.system_code}", details={"findings": len(body.findings)})
    return {"findings": len(body.findings), "assets_upserted": created}


@router.post("/v1/inventory/classify")
def classify(body: dict, caller: Caller = Depends(require("inventory:admin", "inventory:scan"))):
    """Classify sample values in memory; nothing is stored."""
    return {"column": body.get("column", ""), "findings": discovery.classify_column(body.get("column", ""), body.get("samples", []))}


class TextIn(BaseModel):
    text: str = Field(max_length=100_000)
    redact: bool = True


@router.post("/v1/inventory/classify-text")
def classify_free_text(body: TextIn, caller: Caller = Depends(require("inventory:admin", "inventory:scan", "rights:admin"))):
    """Find personal data in free text (tickets, notes, chat logs) and optionally return a redacted copy, for example
    before sharing an access-request export. Nothing is stored."""
    spans = discovery.classify_text(body.text)
    return {"findings": spans, "types": sorted({e["pii_type"] for e in spans}),
            "redacted": discovery.redact(body.text, spans) if body.redact else None}


@router.get("/v1/inventory/lineage")
def lineage(caller: Caller = Depends(require("inventory:admin", "audit:read"))):
    """Purpose -> asset -> processor graph for the lineage view."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        nodes, edges = [], []
        for p in cur.execute("SELECT code, title, lawful_basis FROM consent.purposes WHERE tenant_id=%s", (caller.tenant_id,)):
            nodes.append({"id": f"purpose:{p['code']}", "type": "purpose", "label": p["title"]})
        for a in cur.execute("""SELECT a.asset_id, a.locator, a.data_category, s.code AS system, s.hosting FROM inventory.data_assets a
                                JOIN inventory.systems s USING (system_id) WHERE a.tenant_id=%s""", (caller.tenant_id,)):
            nodes.append({"id": f"asset:{a['asset_id']}", "type": "asset", "label": f"{a['system']}:{a['locator']}",
                          "category": a["data_category"], "hosting": a["hosting"]})
        for v in cur.execute("SELECT code, legal_name, processing_locations FROM vendor.processors WHERE tenant_id=%s", (caller.tenant_id,)):
            nodes.append({"id": f"processor:{v['code']}", "type": "processor", "label": v["legal_name"],
                          "locations": v["processing_locations"]})
        for e in cur.execute("""SELECT p.code, ap.asset_id FROM inventory.asset_purposes ap JOIN consent.purposes p USING (purpose_id)
                                WHERE ap.tenant_id=%s""", (caller.tenant_id,)):
            edges.append({"from": f"purpose:{e['code']}", "to": f"asset:{e['asset_id']}"})
        for e in cur.execute("""SELECT e.from_asset, v.code, e.crosses_border FROM inventory.lineage_edges e
                                JOIN vendor.processors v ON v.processor_id = e.to_processor_id WHERE e.tenant_id=%s""",
                             (caller.tenant_id,)):
            edges.append({"from": f"asset:{e['from_asset']}", "to": f"processor:{e['code']}", "cross_border": e["crosses_border"]})
    return {"nodes": nodes, "edges": edges}


@router.get("/v1/inventory/ropa")
def ropa(caller: Caller = Depends(require("inventory:admin", "audit:read"))):
    """Record of Processing Activities generated from purposes, assets, processors and retention."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("""
            SELECT p.code AS purpose, p.title, p.lawful_basis, p.legitimate_use_clause, p.data_categories,
                   coalesce(array_agg(DISTINCT s.code) FILTER (WHERE s.code IS NOT NULL), '{}') AS systems,
                   coalesce(array_agg(DISTINCT v.legal_name) FILTER (WHERE v.legal_name IS NOT NULL), '{}') AS processors,
                   bool_or(coalesce(e.crosses_border, false)) AS cross_border,
                   (SELECT string_agg(r.code || ' (' || r.basis || ', ' || r.duration::text || ')', '; ')
                      FROM lifecycle.retention_policies r WHERE r.purpose_id = p.purpose_id AND r.active) AS retention
              FROM consent.purposes p
              LEFT JOIN inventory.asset_purposes ap ON ap.purpose_id = p.purpose_id
              LEFT JOIN inventory.data_assets a ON a.asset_id = ap.asset_id
              LEFT JOIN inventory.systems s ON s.system_id = a.system_id
              LEFT JOIN inventory.lineage_edges e ON e.from_asset = a.asset_id
              LEFT JOIN vendor.processors v ON v.processor_id = e.to_processor_id
             WHERE p.tenant_id=%s
             GROUP BY p.purpose_id ORDER BY p.code""", (caller.tenant_id,)).fetchall()
