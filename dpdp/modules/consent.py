"""Consent Management and Notice Engine (Sections 5, 6; Rules 3, 4).

* Purposes and versioned, hashed notices in English + 22 Eighth Schedule languages.
* Append-only, hash-chained consent ledger with signed receipts.
* Decision point (`verify`) that fails closed and enforces children's restrictions.
* One-click withdrawal with downstream halt acknowledgments.
* Consent Manager interoperability (signed inbound webhooks, outbound events, digests).
"""
from __future__ import annotations

import hmac
import json
import logging
import uuid
from datetime import UTC, date, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, Query, Request
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp import regimes
from dpdp.config import (
    MINOR_BLOCKED_TAGS,
    REQUIRED_NOTICE_LOCALES,
    RTL_LOCALES,
    settings,
)
from dpdp.core import audit, crypto, db, events, observability
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem
from dpdp.modules import identity

log = logging.getLogger("dpdp.consent")
router = APIRouter(tags=["consent"])


# ============================================================== purposes
class PurposeIn(BaseModel):
    code: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    title: str
    lawful_basis: Literal["consent", "legitimate_use", "contract", "legal_obligation", "vital_interests", "public_task",
                          "legitimate_interests", "notice"] = Field("consent", description=(
        "consent and legitimate_use (DPDP s.7); contract, legal_obligation, vital_interests, public_task, "
        "legitimate_interests (GDPR Art. 6); notice (CCPA notice at collection). Must be allowed by an enabled law."))
    legitimate_use_clause: str | None = None
    basis_note: str | None = Field(None, description="e.g. the legitimate interest pursued, or the law that obliges it")
    opt_out_category: Literal["sale", "share", "sensitive"] | None = Field(
        None, description="CCPA: this purpose sells or shares personal information, or uses sensitive personal information")
    data_categories: list[str]
    tags: list[str] = []
    child_exemption: str | None = None
    is_essential: bool = False


@router.post("/v1/purposes", status_code=201)
def create_purpose(body: PurposeIn, caller: Caller = Depends(require("consent:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        codes = regimes.for_tenant(cur, caller.tenant_id)
        if body.lawful_basis not in regimes.allowed_bases(codes):
            raise Problem(422, "basis_not_allowed", f"{body.lawful_basis} is not a legal basis under {', '.join(codes)}")
        if not body.basis_note and any(body.lawful_basis in regimes.get(c).get("basis_note_required", []) for c in codes):
            raise Problem(422, "basis_note_required", f"say what the {body.lawful_basis} is (shown in notices and records)")
        if body.opt_out_category and not regimes.honours_gpc(codes) and not any(
                "opt_out" in regimes.get(c)["rights"] for c in codes):
            raise Problem(422, "opt_out_category_unused", "no enabled law has sale/share opt-outs")
        row = cur.execute(
            """INSERT INTO consent.purposes (tenant_id, code, title, lawful_basis, legitimate_use_clause, data_categories,
                                             tags, child_exemption, is_essential, basis_note, opt_out_category)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (tenant_id, code) DO NOTHING RETURNING *""",
            (caller.tenant_id, body.code, body.title, body.lawful_basis, body.legitimate_use_clause,
             body.data_categories, body.tags, body.child_exemption, body.is_essential, body.basis_note,
             body.opt_out_category)).fetchone()
        if not row:
            raise Problem(409, "purpose_exists", body.code)
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="purpose.create",
                     resource=f"purpose:{body.code}", purpose_code=body.code, details=body.model_dump())
    return row


@router.get("/v1/purposes")
def list_purposes(caller: Caller = Depends(require("consent:admin", "consent:verify"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return cur.execute("SELECT * FROM consent.purposes WHERE tenant_id=%s ORDER BY code", (caller.tenant_id,)).fetchall()


def purpose_by_code(cur: Cursor, tenant_id, code: str) -> dict:
    row = cur.execute("SELECT * FROM consent.purposes WHERE tenant_id=%s AND code=%s AND active",
                      (tenant_id, code)).fetchone()
    if not row:
        raise Problem(422, "unknown_purpose", code)
    return row


# ============================================================== notices
class NoticeItemBody(BaseModel):
    title: str
    description: str
    data_items: list[str]
    services_enabled: str
    withdraw_url: str
    rights_url: str
    board_complaint_url: str = "https://www.dpb.gov.in"


class NoticeItemIn(BaseModel):
    purpose: str
    locale: str
    body: NoticeItemBody
    translator_attestation: dict | None = None


class NoticeDraftIn(BaseModel):
    notice_code: str = Field(pattern=r"^[a-z][a-z0-9_\-]{2,63}$")
    items: list[NoticeItemIn]
    required_locales: list[str] = Field(default_factory=lambda: list(REQUIRED_NOTICE_LOCALES))


@router.post("/v1/notices", status_code=201)
def create_notice_draft(body: NoticeDraftIn, caller: Caller = Depends(require("consent:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        ver = cur.execute("SELECT coalesce(max(version),0)+1 AS v FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s",
                          (caller.tenant_id, body.notice_code)).fetchone()["v"]
        nv = cur.execute(
            """INSERT INTO consent.notice_versions (tenant_id, notice_code, version, status, required_locales)
               VALUES (%s,%s,%s,'draft',%s) RETURNING *""",
            (caller.tenant_id, body.notice_code, ver, body.required_locales)).fetchone()
        for it in body.items:
            p = purpose_by_code(cur, caller.tenant_id, it.purpose)
            item = it.body.model_dump()
            cur.execute(
                """INSERT INTO consent.notice_items (tenant_id, notice_version_id, purpose_id, locale, body, item_hash,
                                                     translator_attestation)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (caller.tenant_id, nv["notice_version_id"], p["purpose_id"], it.locale, json.dumps(item),
                 crypto.sha256(crypto.canonical_json({"purpose": it.purpose, "locale": it.locale, "body": item})),
                 json.dumps(it.translator_attestation) if it.translator_attestation else None))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="notice.draft",
                     resource=f"notice:{body.notice_code}:v{ver}", details={"items": len(body.items)})
    return {"notice_code": body.notice_code, "version": ver, "status": "draft"}


class PublishIn(BaseModel):
    locale_waiver: dict | None = Field(None, description="{'missing_locales': [...], 'reason': ..., 'approved_by': DPO}")


@router.get("/v1/notices")
def list_notices(caller: Caller = Depends(require("consent:admin", "audit:read"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        rows = cur.execute(
            """SELECT v.notice_code, v.version, v.status, v.published_at, v.published_by, v.created_at,
                      v.content_hash, v.required_locales,
                      (SELECT count(DISTINCT i.locale) FROM consent.notice_items i
                        WHERE i.notice_version_id = v.notice_version_id) AS locales
                 FROM consent.notice_versions v ORDER BY v.notice_code, v.version DESC""").fetchall()
    for r in rows:
        r["content_hash"] = r["content_hash"].hex() if r["content_hash"] else None
    return rows


@router.post("/v1/notices/{notice_code}/versions/{version}/publish")
def publish_notice(notice_code: str, version: int, body: PublishIn | None = None,
                   caller: Caller = Depends(require("consent:admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        nv = cur.execute("""SELECT * FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s AND version=%s
                            FOR UPDATE""", (caller.tenant_id, notice_code, version)).fetchone()
        if not nv:
            raise Problem(404, "notice_not_found")
        if nv["status"] != "draft":
            raise Problem(409, "notice_not_draft", nv["status"])
        items = cur.execute("""SELECT p.code, i.locale, i.item_hash FROM consent.notice_items i
                               JOIN consent.purposes p USING (purpose_id)
                               WHERE i.notice_version_id=%s ORDER BY p.code, i.locale""",
                            (nv["notice_version_id"],)).fetchall()
        if not items:
            raise Problem(422, "notice_empty")
        missing: dict[str, list[str]] = {}
        for code in sorted({i["code"] for i in items}):
            have = {i["locale"] for i in items if i["code"] == code}
            gap = [loc for loc in nv["required_locales"] if loc not in have]
            if gap:
                missing[code] = gap
        waiver = body.locale_waiver if body else None
        if missing and not (waiver and waiver.get("approved_by") and waiver.get("reason")):
            raise Problem(422, "locales_missing", "every purpose needs all required locales or a DPO waiver",
                          missing=missing)
        content_hash = crypto.sha256(crypto.canonical_json(
            [{"purpose": i["code"], "locale": i["locale"], "item_hash": bytes(i["item_hash"]).hex()} for i in items]))
        cur.execute("""UPDATE consent.notice_versions SET status='retired'
                       WHERE tenant_id=%s AND notice_code=%s AND status='published'""", (caller.tenant_id, notice_code))
        cur.execute("""UPDATE consent.notice_versions SET status='published', content_hash=%s, published_at=now(),
                              published_by=%s, locale_waiver=%s WHERE notice_version_id=%s""",
                    (content_hash, caller.actor, json.dumps({"missing": missing, **waiver}) if missing else None,
                     nv["notice_version_id"]))
        audit.record(cur, caller.tenant_id, actor_type="user", actor_id=caller.actor, action="notice.publish",
                     resource=f"notice:{notice_code}:v{version}",
                     details={"content_hash": content_hash.hex(), "waived_locales": missing})
    return {"notice_code": notice_code, "version": version, "status": "published",
            "content_hash": f"sha256:{content_hash.hex()}"}


def _render_notice(cur: Cursor, tenant_id, notice_code: str, locale: str, version: int | None = None) -> dict:
    q = "SELECT * FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s AND "
    nv = cur.execute(q + ("version=%s" if version else "status='published'"),
                     (tenant_id, notice_code, version) if version else (tenant_id, notice_code)).fetchone()
    if not nv or nv["status"] == "draft":
        raise Problem(404, "notice_not_found")
    rows = cur.execute("""SELECT p.code, p.is_essential, p.lawful_basis, i.locale, i.body FROM consent.notice_items i
                          JOIN consent.purposes p USING (purpose_id) WHERE i.notice_version_id=%s ORDER BY p.code""",
                       (nv["notice_version_id"],)).fetchall()
    rank = lambda r: 0 if r["locale"] == locale else 1 if r["locale"] == "en-IN" else 2  # noqa: E731
    by_purpose: dict[str, dict] = {}
    for r in rows:
        if r["code"] not in by_purpose or rank(r) < rank(by_purpose[r["code"]]):
            by_purpose[r["code"]] = r
    tenant = cur.execute("SELECT legal_name, dpo_contact FROM core.tenants WHERE tenant_id=%s", (tenant_id,)).fetchone()
    return {
        "notice_code": notice_code, "version": nv["version"], "status": nv["status"],
        "content_hash": f"sha256:{bytes(nv['content_hash']).hex()}", "locale": locale,
        "direction": "rtl" if locale in RTL_LOCALES else "ltr",
        "data_fiduciary": tenant["legal_name"], "dpo_contact": tenant["dpo_contact"],
        "items": [{"purpose": r["code"], "essential": r["is_essential"], "locale": r["locale"],
                   "fallback": r["locale"] != locale, **r["body"]} for r in by_purpose.values()],
    }


@router.get("/v1/public/{tenant_slug}/notices/{notice_code}")
def get_public_notice(tenant_slug: str, notice_code: str, locale: str = "en-IN", version: int | None = None):
    """Unauthenticated: what the SDK renders. Purpose items only, never bundled with T&Cs."""
    with db.unscoped() as cur:
        tid = cur.execute("SELECT core.tenant_by_slug(%s) AS t", (tenant_slug,)).fetchone()["t"]
    if not tid:
        raise Problem(404, "tenant_not_found")
    with db.tx(tid, "public") as cur:
        return _render_notice(cur, tid, notice_code, locale, version)


# ============================================================== ledger core
def append_artifact(cur: Cursor, tenant_id, *, principal_token: str, purpose: dict, status: str, locale: str,
                    source: str, captured_via: str, occurred_at: datetime, actor: str,
                    notice_version_id=None, notice_item_hash: bytes | None = None, evidence: dict | None = None,
                    receipt_id: str | None = None, guardian_token: str | None = None,
                    guardian_verification_id=None, consent_manager_code: str | None = None,
                    cm_artifact_ref: str | None = None, exclude_subscriber=None) -> dict:
    """Append one artifact, maintain current state and the per-(principal, purpose) hash chain,
    emit the event and the audit entry, all in the caller's transaction."""
    state = cur.execute("""SELECT * FROM consent.consent_state WHERE tenant_id=%s AND principal_token=%s AND purpose_id=%s
                           FOR UPDATE""", (tenant_id, principal_token, purpose["purpose_id"])).fetchone()
    seq = (state["consent_seq"] if state else 0) + 1
    prev = bytes(state["last_hash"]) if state else None
    artifact_id = uuid.uuid4()
    hashed = {"artifact_id": str(artifact_id), "tenant_id": str(tenant_id), "principal_token": principal_token,
              "purpose": purpose["code"], "consent_seq": seq, "status": status, "locale": locale, "source": source,
              "notice_item_hash": notice_item_hash.hex() if notice_item_hash else None,
              "guardian_token": guardian_token, "occurred_at": occurred_at.astimezone(UTC).isoformat()}
    row_hash = crypto.chain_hash(prev, hashed)
    art = cur.execute(
        """INSERT INTO consent.consent_artifacts
             (artifact_id, tenant_id, principal_token, purpose_id, consent_seq, status, notice_version_id, notice_item_hash,
              locale, source, consent_manager_code, cm_artifact_ref, guardian_token, guardian_verification_id, captured_via,
              evidence, receipt_id, occurred_at, prev_hash, row_hash)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
        (artifact_id, tenant_id, principal_token, purpose["purpose_id"], seq, status, notice_version_id, notice_item_hash,
         locale, source, consent_manager_code, cm_artifact_ref, guardian_token, guardian_verification_id, captured_via,
         json.dumps(evidence or {}), receipt_id, occurred_at, prev, row_hash)).fetchone()
    cur.execute(
        """INSERT INTO consent.consent_state (tenant_id, principal_token, purpose_id, status, consent_seq, artifact_id,
                                              last_hash, updated_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,now())
           ON CONFLICT (tenant_id, principal_token, purpose_id) DO UPDATE
             SET status=EXCLUDED.status, consent_seq=EXCLUDED.consent_seq, artifact_id=EXCLUDED.artifact_id,
                 last_hash=EXCLUDED.last_hash, updated_at=now()""",
        (tenant_id, principal_token, purpose["purpose_id"], status, seq, artifact_id, row_hash))
    events.emit(cur, tenant_id, "consent.v1", f"consent.{status}", f"{principal_token}:{purpose['code']}",
                {"artifact_id": str(artifact_id), "principal_token": principal_token, "purpose": purpose["code"],
                 "status": status, "consent_seq": seq, "source": source,
                 "occurred_at": occurred_at.astimezone(UTC).isoformat()},
                exclude_subscriber=exclude_subscriber)
    audit.record(cur, tenant_id, actor_type="principal" if source == "direct" else "service", actor_id=actor,
                 action=f"consent.{status}", resource=f"consent_artifact:{artifact_id}", purpose_code=purpose["code"],
                 details={"principal_token": principal_token, "consent_seq": seq, "source": source})
    if status == "withdrawn":
        cur.execute("""INSERT INTO consent.halt_acknowledgments (tenant_id, artifact_id, subscriber_id, due_at)
                       SELECT tenant_id, %s, subscriber_id, now() + halt_ack_sla FROM core.subscribers
                        WHERE active AND 'consent.v1' = ANY(topics) AND kind IN ('internal_app','processor')""",
                    (artifact_id,))
    return art


# ============================================================== record consent
class Decision(BaseModel):
    purpose: str
    status: Literal["granted", "denied"]


class NoticeRef(BaseModel):
    code: str
    version: int
    content_hash: str


class AgeAssertion(BaseModel):
    declared_dob: date
    method: str = "self_declared"


class ConsentIn(BaseModel):
    principal_ref: str = Field(min_length=1, max_length=256)
    notice: NoticeRef
    locale: str = "en-IN"
    captured_via: str = "api"
    occurred_at: datetime
    decisions: list[Decision] = Field(min_length=1)
    age_assertion: AgeAssertion | None = None
    guardian_ref: str | None = None
    contact: dict | None = Field(None, description="{'email':..., 'mobile':...} for notices; stored encrypted")
    evidence: dict = {}


def _evidence(e: dict) -> dict:
    """Never store raw IP or user agent: keep salted hashes only."""
    out = {k: v for k, v in e.items() if k not in ("ip", "user_agent")}
    for k in ("ip", "user_agent"):
        if e.get(k):
            out[f"{k}_hash"] = crypto.sha256(str(e[k]).encode()).hex()
    return out


@router.post("/v1/consent", status_code=201)
def record_consent(body: ConsentIn, caller: Caller = Depends(require("consent:write"))):
    tid = caller.tenant_id
    with db.tx(tid, caller.actor) as cur:
        nv = cur.execute("SELECT * FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s AND version=%s",
                         (tid, body.notice.code, body.notice.version)).fetchone()
        if not nv or nv["status"] == "draft":
            raise Problem(404, "notice_not_found")
        if nv["status"] != "published":
            raise Problem(409, "notice_retired", "consent must be captured against the current notice")
        if body.notice.content_hash.removeprefix("sha256:") != bytes(nv["content_hash"]).hex():
            raise Problem(409, "notice_mismatch", "content_hash does not match the published notice")
        principal = identity.get_or_create(cur, tid, body.principal_ref,
                                           dob=body.age_assertion.declared_dob if body.age_assertion else None,
                                           contact=body.contact, locale=body.locale)
        token = principal["principal_token"]

        guardian_token = verification_id = None
        source = "direct"
        if principal["is_minor"] or principal["disability_guardianship"]:
            if not body.guardian_ref:
                return _pending_guardian(cur, tid, token, caller)
            g = identity.resolve(cur, tid, body.guardian_ref)
            ver = g and cur.execute(
                """SELECT * FROM identity.guardian_verifications WHERE tenant_id=%s AND child_token=%s
                   AND guardian_token=%s AND status='verified' ORDER BY created_at DESC LIMIT 1""",
                (tid, token, g["principal_token"])).fetchone()
            if not ver:
                return _pending_guardian(cur, tid, token, caller)
            guardian_token, verification_id, source = g["principal_token"], ver["verification_id"], "guardian"

        receipt_id = crypto.new_token("rcpt")
        artifacts, seen = [], set()
        for d in body.decisions:
            if d.purpose in seen:
                raise Problem(422, "duplicate_purpose", d.purpose)
            seen.add(d.purpose)
            p = purpose_by_code(cur, tid, d.purpose)
            if p["lawful_basis"] != "consent":
                raise Problem(422, "not_a_consent_purpose", f"{d.purpose} relies on {p['lawful_basis']}, not consent")
            if p["is_essential"] and d.status == "denied":
                raise Problem(422, "essential_purpose", f"{d.purpose} is essential; block the service instead")
            if principal["is_minor"] and d.status == "granted" and MINOR_BLOCKED_TAGS & set(p["tags"]) \
                    and not p["child_exemption"]:
                raise Problem(422, "minor_restricted_purpose",
                              f"{d.purpose} involves tracking/profiling/targeted ads and cannot apply to a child")
            item = cur.execute("""SELECT item_hash FROM consent.notice_items WHERE notice_version_id=%s AND purpose_id=%s
                                  ORDER BY (locale = %s) DESC, (locale = 'en-IN') DESC LIMIT 1""",
                               (nv["notice_version_id"], p["purpose_id"], body.locale)).fetchone()
            if not item:
                raise Problem(422, "purpose_not_in_notice", d.purpose)
            art = append_artifact(cur, tid, principal_token=token, purpose=p, status=d.status, locale=body.locale,
                                  source=source, captured_via=body.captured_via, occurred_at=body.occurred_at,
                                  actor=caller.actor, notice_version_id=nv["notice_version_id"],
                                  notice_item_hash=bytes(item["item_hash"]), evidence=_evidence(body.evidence),
                                  receipt_id=receipt_id, guardian_token=guardian_token,
                                  guardian_verification_id=verification_id)
            artifacts.append({"artifact_id": str(art["artifact_id"]), "purpose": d.purpose, "status": d.status,
                              "consent_seq": art["consent_seq"], "row_hash": bytes(art["row_hash"]).hex()})
        identity.touch_activity(cur, tid, token)
        recorded_at = datetime.now(UTC).isoformat()
    receipt = {"receipt_id": receipt_id, "tenant_id": str(tid), "principal_token": token,
               "notice": body.notice.model_dump(), "artifacts": artifacts, "recorded_at": recorded_at}
    return {"receipt_id": receipt_id, "principal_token": token, "artifacts": artifacts, "recorded_at": recorded_at,
            "receipt_signature": crypto.sign_compact(receipt),
            "withdraw_url": f"{settings().public_base_url}/portal/withdraw?receipt={receipt_id}"}


def _pending_guardian(cur: Cursor, tid, token: str, caller: Caller):
    from fastapi.responses import JSONResponse
    audit.record(cur, tid, actor_type="service", actor_id=caller.actor, action="consent.pending_guardian",
                 resource=f"principal:{token}", outcome="denied")
    return JSONResponse(status_code=202, content={
        "state": "pending_guardian", "principal_token": token,
        "detail": "Data Principal is a child or a person with a lawful guardian; verifiable guardian consent required",
        "guardian_flow_url": f"{settings().public_base_url}/portal/guardian?principal={token}"})


# ============================================================== verify
_PURPOSES: dict[tuple, tuple[float, dict | None]] = {}
PURPOSE_CACHE_SECONDS = 30.0


def _purpose_cached(cur: Cursor, tenant_id, code: str) -> dict | None:
    """Purpose definitions change rarely; cache them briefly. Consent state itself is never cached."""
    import time
    key, now = (str(tenant_id), code), time.monotonic()
    hit = _PURPOSES.get(key)
    if hit and now - hit[0] < PURPOSE_CACHE_SECONDS:
        return hit[1]
    p = cur.execute("SELECT * FROM consent.purposes WHERE tenant_id=%s AND code=%s", (tenant_id, code)).fetchone()
    if p is not None:  # never cache "unknown", so a newly created purpose works at once
        if len(_PURPOSES) > 50_000:
            _PURPOSES.clear()
        _PURPOSES[key] = (now, p)
    return p


NON_CONSENT_BASES = {"contract", "legal_obligation", "vital_interests", "public_task", "notice"}


def _opt_out_check(cur: Cursor, tenant_id, p: dict, principal: dict | None, gpc: bool, base: dict) -> dict | None:
    """CCPA sale/share and sensitive-data opt-outs, GPC, and GDPR objections. Only runs for purposes that need it."""
    from dpdp.modules import privacy
    cat, token = p["opt_out_category"], principal["principal_token"] if principal else None
    if cat in ("sale", "share"):
        if gpc and regimes.honours_gpc(regimes.for_tenant(cur, tenant_id)):
            if token:
                regime = next(c for c in regimes.for_tenant(cur, tenant_id) if regimes.get(c).get("honours_gpc"))
                privacy.record_opt_out(cur, tenant_id, token, "sale_share", regime=regime, source="gpc", actor="gpc-signal")
            return {**base, "decision": "deny", "reason": "gpc_opt_out", "opt_out_honoured": True}
        if token and privacy.opted_out(cur, tenant_id, token, "sale_share"):
            return {**base, "decision": "deny", "reason": "opted_out", "opt_out_honoured": True}
        if principal and principal["is_minor"] and p["lawful_basis"] != "consent":
            return {**base, "decision": "deny", "reason": "minor_requires_opt_in"}
    if cat == "sensitive" and token and privacy.opted_out(cur, tenant_id, token, "sensitive"):
        return {**base, "decision": "deny", "reason": "limited_by_principal", "opt_out_honoured": True}
    if p["lawful_basis"] == "legitimate_interests" and token and privacy.opted_out(cur, tenant_id, token, "objection", p["code"]):
        return {**base, "decision": "deny", "reason": "objected"}
    return None


def decide(cur: Cursor, tenant_id, principal_ref: str, purpose_code: str, at: datetime | None = None,
           gpc: bool = False) -> dict:
    """The policy decision point. Never raises for unknown principals: absence of consent is a deny."""
    p = _purpose_cached(cur, tenant_id, purpose_code)
    base = {"purpose": purpose_code, "evaluated_at": datetime.now(UTC).isoformat(),
            "decision_ttl_seconds": settings().verify_cache_ttl}
    if not p or not p["active"]:
        return {**base, "decision": "deny", "reason": "unknown_purpose"}
    principal = identity.resolve(cur, tenant_id, principal_ref, with_state_for=None if at else p["purpose_id"])
    flags = {"minor": bool(principal and principal["is_minor"]),
             "guardian_managed": bool(principal and (principal["is_minor"] or principal["disability_guardianship"]))}
    base["principal"] = flags
    if flags["minor"] and MINOR_BLOCKED_TAGS & set(p["tags"]) and not p["child_exemption"]:
        return {**base, "decision": "deny", "reason": "minor_restricted_purpose"}
    if p["opt_out_category"] or p["lawful_basis"] == "legitimate_interests":
        blocked = _opt_out_check(cur, tenant_id, p, principal, gpc, base)
        if blocked:
            return blocked
    if p["lawful_basis"] == "legitimate_use":
        return {**base, "decision": "allow", "basis": "legitimate_use", "clause": p["legitimate_use_clause"]}
    if p["lawful_basis"] in NON_CONSENT_BASES or p["lawful_basis"] == "legitimate_interests":
        return {**base, "decision": "allow", "basis": p["lawful_basis"], "basis_note": p["basis_note"]}
    if not principal:
        return {**base, "decision": "deny", "reason": "no_consent"}
    if flags["guardian_managed"] and principal["guardian_state"] != "verified":
        return {**base, "decision": "deny", "reason": "guardian_consent_pending"}
    if at:
        st = cur.execute("""SELECT status, consent_seq, artifact_id FROM consent.consent_artifacts
                            WHERE tenant_id=%s AND principal_token=%s AND purpose_id=%s AND recorded_at <= %s
                            ORDER BY consent_seq DESC LIMIT 1""",
                         (tenant_id, principal["principal_token"], p["purpose_id"], at)).fetchone()
    else:  # current state came back with the principal in one round trip
        st = ({"status": principal["_st_status"], "consent_seq": principal["_st_seq"], "artifact_id": principal["_st_artifact"]}
              if principal["_st_status"] else None)
    if not st:
        return {**base, "decision": "deny", "reason": "no_consent"}
    if st["status"] != "granted":
        reason = {"withdrawn": "withdrawn", "expired": "expired"}.get(st["status"], "no_consent")
        return {**base, "decision": "deny", "reason": reason, "status": st["status"], "consent_seq": st["consent_seq"]}
    return {**base, "decision": "allow", "basis": "consent", "status": "granted",
            "artifact_id": str(st["artifact_id"]), "consent_seq": st["consent_seq"]}


@router.get("/v1/consent/verify")
def verify(principal_ref: str, purpose: str, at: datetime | None = None,
           gpc: bool = Query(False, description="true when the visitor's browser sent Sec-GPC: 1 (Global Privacy Control)"),
           caller: Caller = Depends(require("consent:verify"))):
    try:
        with db.tx(caller.tenant_id, caller.actor) as cur:
            d = decide(cur, caller.tenant_id, principal_ref, purpose, at, gpc=gpc)
        observability.count("dpdp_consent_decisions_total", decision=d["decision"], reason=d.get("reason", d.get("basis", "")))
        return d
    except Problem:
        raise
    except Exception:  # fail closed
        log.exception("consent decision failed; answering deny")
        return {"decision": "deny", "purpose": purpose, "reason": "decision_unavailable"}


class VerifyItem(BaseModel):
    principal_ref: str = Field(min_length=1, max_length=256)
    purpose: str


class VerifyBatchIn(BaseModel):
    checks: list[VerifyItem] = Field(max_length=500)
    at: datetime | None = None
    gpc: bool = False


@router.post("/v1/consent/verify:batch")
def verify_batch(body: VerifyBatchIn, caller: Caller = Depends(require("consent:verify"))):
    try:
        with db.tx(caller.tenant_id, caller.actor) as cur:
            return {"results": [{"principal_ref": c.principal_ref,
                                 **decide(cur, caller.tenant_id, c.principal_ref, c.purpose, body.at, gpc=body.gpc)}
                                for c in body.checks]}
    except Problem:
        raise
    except Exception:  # fail closed for the whole batch
        log.exception("batch consent decision failed; answering deny")
        return {"results": [{"principal_ref": c.principal_ref, "decision": "deny", "purpose": c.purpose,
                             "reason": "decision_unavailable"} for c in body.checks]}


# ============================================================== withdraw
class WithdrawIn(BaseModel):
    principal_ref: str
    purposes: list[str] | Literal["all"]
    channel: str = "api"


def withdraw_purposes(cur: Cursor, tenant_id, token: str, purpose_codes: list[str] | None, *, actor: str,
                      channel: str, source: str = "direct", consent_manager_code: str | None = None,
                      cm_artifact_ref: str | None = None, exclude_subscriber=None,
                      occurred_at: datetime | None = None) -> list[dict]:
    from dpdp.modules import lifecycle
    q = """SELECT p.* FROM consent.consent_state s JOIN consent.purposes p USING (purpose_id)
           WHERE s.tenant_id=%s AND s.principal_token=%s AND s.status='granted'"""
    rows = cur.execute(q + (" AND p.code = ANY(%s)" if purpose_codes else ""),
                       (tenant_id, token, purpose_codes) if purpose_codes else (tenant_id, token)).fetchall()
    out = []
    for p in rows:
        if p["is_essential"]:
            continue  # withdrawing an essential purpose means closing the account: handled as an erasure DSAR
        art = append_artifact(cur, tenant_id, principal_token=token, purpose=p, status="withdrawn", locale="en-IN",
                              source=source, captured_via=channel, occurred_at=occurred_at or datetime.now(UTC),
                              actor=actor, consent_manager_code=consent_manager_code, cm_artifact_ref=cm_artifact_ref,
                              exclude_subscriber=exclude_subscriber)
        consumers = cur.execute("""SELECT s.code, h.due_at FROM consent.halt_acknowledgments h
                                   JOIN core.subscribers s USING (subscriber_id) WHERE h.artifact_id=%s""",
                                (art["artifact_id"],)).fetchall()
        out.append({"purpose": p["code"], "artifact_id": str(art["artifact_id"]), "consent_seq": art["consent_seq"],
                    "halt_ack_required": [{"consumer": c["code"], "due_at": c["due_at"].isoformat()} for c in consumers]})
        lifecycle.on_consent_withdrawn(cur, tenant_id, token, p, actor)
    return out


@router.post("/v1/consent/withdraw")
def withdraw(body: WithdrawIn, caller: Caller = Depends(require("consent:write"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        principal = identity.resolve(cur, caller.tenant_id, body.principal_ref)
        if not principal:
            raise Problem(404, "principal_not_found")
        codes = None if body.purposes == "all" else list(body.purposes)
        result = withdraw_purposes(cur, caller.tenant_id, principal["principal_token"], codes,
                                   actor=caller.actor, channel=body.channel)
    return {"principal_token": principal["principal_token"], "withdrawn": result}


class HaltAckIn(BaseModel):
    subscriber_code: str
    detail: dict = {}


@router.post("/v1/consent/withdrawals/{artifact_id}/ack")
def ack_halt(artifact_id: uuid.UUID, body: HaltAckIn, caller: Caller = Depends(require("consent:ack", "consent:write"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        n = cur.execute("""UPDATE consent.halt_acknowledgments h SET acked_at=now(), ack_detail=%s
                           FROM core.subscribers s
                           WHERE h.subscriber_id=s.subscriber_id AND s.code=%s AND h.artifact_id=%s AND h.acked_at IS NULL""",
                        (json.dumps(body.detail), body.subscriber_code, artifact_id)).rowcount
        if not n:
            raise Problem(404, "no_pending_ack")
        audit.record(cur, caller.tenant_id, actor_type="service", actor_id=body.subscriber_code,
                     action="consent.halt_ack", resource=f"consent_artifact:{artifact_id}")
    return {"artifact_id": str(artifact_id), "acked": body.subscriber_code}


@router.get("/v1/consent/withdrawals/{artifact_id}")
def withdrawal_status(artifact_id: uuid.UUID, caller: Caller = Depends(require("consent:admin", "consent:write"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        rows = cur.execute("""SELECT s.code, h.due_at, h.acked_at, (h.acked_at IS NULL AND h.due_at < now()) AS overdue
                              FROM consent.halt_acknowledgments h JOIN core.subscribers s USING (subscriber_id)
                              WHERE h.artifact_id=%s ORDER BY s.code""", (artifact_id,)).fetchall()
    return {"artifact_id": str(artifact_id), "consumers": rows,
            "all_halted": all(r["acked_at"] for r in rows)}


@router.get("/v1/consent/history")
def history(principal_ref: str, caller: Caller = Depends(require("consent:admin", "audit:read"))):
    """Full ledger for one principal, with per-purpose chain verification (proof of consent, s.6(10))."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        principal = identity.resolve(cur, caller.tenant_id, principal_ref)
        if not principal:
            raise Problem(404, "principal_not_found")
        rows = cur.execute("""SELECT a.*, p.code AS purpose FROM consent.consent_artifacts a JOIN consent.purposes p USING (purpose_id)
                              WHERE a.tenant_id=%s AND a.principal_token=%s ORDER BY p.code, a.consent_seq""",
                           (caller.tenant_id, principal["principal_token"])).fetchall()
    chains: dict[str, dict] = {}
    for a in rows:
        c = chains.setdefault(a["purpose"], {"valid": True, "prev": None})
        hashed = {"artifact_id": str(a["artifact_id"]), "tenant_id": str(a["tenant_id"]),
                  "principal_token": a["principal_token"], "purpose": a["purpose"], "consent_seq": a["consent_seq"],
                  "status": a["status"], "locale": a["locale"], "source": a["source"],
                  "notice_item_hash": bytes(a["notice_item_hash"]).hex() if a["notice_item_hash"] else None,
                  "guardian_token": a["guardian_token"],
                  "occurred_at": a["occurred_at"].astimezone(UTC).isoformat()}
        ok = (bytes(a["prev_hash"]) if a["prev_hash"] else None) == c["prev"] and \
            crypto.chain_hash(c["prev"], hashed) == bytes(a["row_hash"])
        c["valid"] = c["valid"] and ok
        c["prev"] = bytes(a["row_hash"])
    return {"principal_token": principal["principal_token"],
            "chains": {k: {"valid": v["valid"]} for k, v in chains.items()},
            "artifacts": [{"artifact_id": str(a["artifact_id"]), "purpose": a["purpose"], "status": a["status"],
                           "consent_seq": a["consent_seq"], "source": a["source"], "locale": a["locale"],
                           "occurred_at": a["occurred_at"], "recorded_at": a["recorded_at"],
                           "receipt_id": a["receipt_id"]} for a in rows]}


@router.post("/v1/consent/receipts/verify")
def verify_receipt(body: dict):
    """Anyone holding a receipt can check its signature offline or here."""
    try:
        return {"valid": True, "payload": crypto.verify_compact(body["receipt_signature"])}
    except Exception:
        return {"valid": False}


# ============================================================== Consent Manager interoperability
class CMPrincipal(BaseModel):
    cm_principal_id: str | None = None
    fiduciary_principal_ref: str


class CMEventIn(BaseModel):
    event_id: str
    event_type: Literal["consent.granted", "consent.withdrawn"]
    cm_artifact_ref: str
    cm_sequence: int
    principal: CMPrincipal
    purposes: list[str]
    notice_ref: NoticeRef | dict | None = None
    occurred_at: datetime


@router.post("/v1/integrations/{tenant_slug}/consent-managers/{cm_code}/events", status_code=202)
async def consent_manager_event(tenant_slug: str, cm_code: str, request: Request,
                                x_cm_signature: str = Header(...), x_cm_timestamp: str = Header(...)):
    raw = await request.body()
    with db.unscoped() as cur:
        tid = cur.execute("SELECT core.tenant_by_slug(%s) AS t", (tenant_slug,)).fetchone()["t"]
    if not tid:
        raise Problem(404, "tenant_not_found")
    with db.tx(tid, f"cm:{cm_code}") as cur:
        sub = cur.execute("""SELECT * FROM core.subscribers WHERE tenant_id=%s AND code=%s AND kind='consent_manager'
                             AND active""", (tid, cm_code)).fetchone()
        if not sub:
            raise Problem(404, "consent_manager_not_registered")
        expected = crypto.hmac_signature(bytes(sub["signing_secret"]), x_cm_timestamp, raw)
        if not hmac.compare_digest(expected, x_cm_signature):
            raise Problem(401, "bad_signature")
        try:
            ts = datetime.fromisoformat(x_cm_timestamp.replace("Z", "+00:00"))
        except ValueError:
            raise Problem(400, "bad_timestamp") from None
        if abs(datetime.now(UTC) - ts) > settings().cm_max_clock_skew:
            raise Problem(401, "stale_request", "timestamp outside the replay window")
        ev = CMEventIn.model_validate_json(raw)
        if cur.execute("SELECT 1 FROM consent.cm_events WHERE tenant_id=%s AND subscriber_id=%s AND event_id=%s",
                       (tid, sub["subscriber_id"], ev.event_id)).fetchone():
            return {"event_id": ev.event_id, "status": "duplicate"}
        last = cur.execute("""SELECT max(cm_sequence) AS s FROM consent.cm_events WHERE tenant_id=%s AND subscriber_id=%s
                              AND payload->>'cm_artifact_ref' = %s AND result='applied'""",
                           (tid, sub["subscriber_id"], ev.cm_artifact_ref)).fetchone()["s"]

        def log(result: str):
            cur.execute("""INSERT INTO consent.cm_events (tenant_id, subscriber_id, event_id, cm_sequence, result, payload)
                           VALUES (%s,%s,%s,%s,%s,%s)""", (tid, sub["subscriber_id"], ev.event_id, ev.cm_sequence, result,
                                                          raw.decode()))
        if last is not None and ev.cm_sequence <= last:
            log("stale")
            return {"event_id": ev.event_id, "status": "stale"}
        principal = identity.resolve(cur, tid, ev.principal.fiduciary_principal_ref)
        if not principal:
            log("unmatched_principal")
            audit.record(cur, tid, actor_type="consent_manager", actor_id=cm_code, action="cm.unmatched_principal",
                         resource=f"cm_event:{ev.event_id}", outcome="error")
            return {"event_id": ev.event_id, "status": "unmatched_principal"}
        token = principal["principal_token"]
        applied = []
        if ev.event_type == "consent.withdrawn":
            applied = withdraw_purposes(cur, tid, token, ev.purposes, actor=f"cm:{cm_code}", channel="consent_manager",
                                        source="consent_manager", consent_manager_code=cm_code,
                                        cm_artifact_ref=ev.cm_artifact_ref, exclude_subscriber=sub["subscriber_id"],
                                        occurred_at=ev.occurred_at)
        else:
            nv = cur.execute("""SELECT * FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s AND status='published'""",
                             (tid, (ev.notice_ref.code if isinstance(ev.notice_ref, NoticeRef) else "")
                              )).fetchone() if ev.notice_ref else None
            for code in ev.purposes:
                p = purpose_by_code(cur, tid, code)
                if principal["is_minor"] and MINOR_BLOCKED_TAGS & set(p["tags"]) and not p["child_exemption"]:
                    continue
                item = nv and cur.execute("""SELECT item_hash FROM consent.notice_items WHERE notice_version_id=%s
                                             AND purpose_id=%s AND locale='en-IN'""",
                                          (nv["notice_version_id"], p["purpose_id"])).fetchone()
                art = append_artifact(cur, tid, principal_token=token, purpose=p, status="granted", locale="en-IN",
                                      source="consent_manager", captured_via="consent_manager",
                                      occurred_at=ev.occurred_at, actor=f"cm:{cm_code}",
                                      notice_version_id=nv["notice_version_id"] if nv else None,
                                      notice_item_hash=bytes(item["item_hash"]) if item else None,
                                      consent_manager_code=cm_code, cm_artifact_ref=ev.cm_artifact_ref,
                                      exclude_subscriber=sub["subscriber_id"])
                applied.append({"purpose": code, "artifact_id": str(art["artifact_id"]), "consent_seq": art["consent_seq"]})
        log("applied")
    return {"event_id": ev.event_id, "status": "applied", "artifacts": applied}


@router.get("/v1/integrations/consent-managers/{cm_code}/digest")
def cm_digest(cm_code: str, caller: Caller = Depends(require("consent:admin"))):
    """Per-principal digest of current state for consents that came through this Consent Manager.
    Both sides compute it the same way to find drift."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        rows = cur.execute("""SELECT s.principal_token, p.code, s.status, s.consent_seq FROM consent.consent_state s
                              JOIN consent.purposes p USING (purpose_id)
                              WHERE s.tenant_id=%s AND s.principal_token IN
                                (SELECT DISTINCT principal_token FROM consent.consent_artifacts
                                  WHERE tenant_id=%s AND consent_manager_code=%s)
                              ORDER BY 1, 2""", (caller.tenant_id, caller.tenant_id, cm_code)).fetchall()
    per: dict[str, list] = {}
    for r in rows:
        per.setdefault(r["principal_token"], []).append([r["code"], r["status"]])
    return {"consent_manager": cm_code, "principals": {k: crypto.sha256(crypto.canonical_json(v)).hex() for k, v in per.items()}}
