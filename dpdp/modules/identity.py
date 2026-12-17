"""Data Principal identity and tokenisation vault; children and lawful-guardian verification
(Section 9, Rules 10-12)."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends
from psycopg import Cursor
from pydantic import BaseModel, Field

from dpdp.core import audit, crypto, db
from dpdp.core.auth import Caller, require
from dpdp.core.errors import Problem

router = APIRouter(prefix="/v1/principals", tags=["principals"])


_KEYS: dict[str, bytes] = {}


def _tenant_key(cur: Cursor, tenant_id) -> bytes:
    # The lookup-hash key never changes for a tenant, so it is read once per process.
    k = _KEYS.get(str(tenant_id))
    if k is None:
        k = bytes(cur.execute("SELECT hmac_key FROM core.tenants WHERE tenant_id=%s", (tenant_id,)).fetchone()["hmac_key"])
        _KEYS[str(tenant_id)] = k
    return k


def age_on(dob: date, today: date | None = None) -> int:
    today = today or date.today()
    return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))


def resolve(cur: Cursor, tenant_id, principal_ref: str, with_state_for=None) -> dict | None:
    """Find a principal by the fiduciary's reference. With with_state_for (a purpose_id), the current consent state for
    that purpose is joined in as _st_status/_st_seq/_st_artifact, saving a round trip on the verify hot path."""
    h = crypto.lookup_hash(_tenant_key(cur, tenant_id), principal_ref)
    if with_state_for is None:
        return cur.execute("SELECT * FROM identity.principals WHERE tenant_id=%s AND ref_hash=%s AND erased_at IS NULL",
                           (tenant_id, h)).fetchone()
    return cur.execute("""SELECT p.*, s.status AS _st_status, s.consent_seq AS _st_seq, s.artifact_id AS _st_artifact
                            FROM identity.principals p
                            LEFT JOIN consent.consent_state s ON s.tenant_id = p.tenant_id
                                 AND s.principal_token = p.principal_token AND s.purpose_id = %s
                           WHERE p.tenant_id=%s AND p.ref_hash=%s AND p.erased_at IS NULL""",
                       (with_state_for, tenant_id, h)).fetchone()


def by_token(cur: Cursor, tenant_id, token: str) -> dict | None:
    return cur.execute("SELECT * FROM identity.principals WHERE tenant_id=%s AND principal_token=%s",
                       (tenant_id, token)).fetchone()


def normalise_mobile(m: str) -> str:
    digits = "".join(ch for ch in m if ch.isdigit())
    return digits[-10:] if len(digits) >= 10 else digits


def contact_hashes(cur: Cursor, tenant_id, contact: dict | None) -> tuple[bytes | None, bytes | None]:
    if not contact:
        return None, None
    key = _tenant_key(cur, tenant_id)
    e = crypto.lookup_hash(key, contact["email"].strip().lower()) if contact.get("email") else None
    m = crypto.lookup_hash(key, normalise_mobile(contact["mobile"])) if contact.get("mobile") else None
    return e, m


def by_contact(cur: Cursor, tenant_id, identifier: str) -> dict | None:
    key = _tenant_key(cur, tenant_id)
    if "@" in identifier:
        h, col = crypto.lookup_hash(key, identifier.strip().lower()), "email_hash"
    else:
        h, col = crypto.lookup_hash(key, normalise_mobile(identifier)), "mobile_hash"
    return cur.execute(f"SELECT * FROM identity.principals WHERE tenant_id=%s AND {col}=%s AND erased_at IS NULL "  # nosec B608
                       "ORDER BY created_at LIMIT 1", (tenant_id, h)).fetchone()


def get_or_create(cur: Cursor, tenant_id, principal_ref: str, *, dob: date | None = None,
                  contact: dict | None = None, locale: str = "en-IN") -> dict:
    existing = resolve(cur, tenant_id, principal_ref)
    eh, mh = contact_hashes(cur, tenant_id, contact)
    if existing:
        updates, params = [], []
        if dob and not existing["date_of_birth"]:
            updates += ["date_of_birth=%s", "is_minor=%s"]
            params += [dob, age_on(dob) < 18]
        if contact:
            updates += ["contact_ciphertext=%s", "email_hash=coalesce(%s, email_hash)", "mobile_hash=coalesce(%s, mobile_hash)"]
            params += [crypto.encrypt_json(tenant_id, contact), eh, mh]
        if updates:
            existing = cur.execute(
                f"UPDATE identity.principals SET {', '.join(updates)} WHERE tenant_id=%s AND principal_token=%s RETURNING *",  # nosec B608
                (*params, tenant_id, existing["principal_token"])).fetchone()
        return existing
    _check_principal_quota(cur, tenant_id)
    is_minor = bool(dob and age_on(dob) < 18)
    row = cur.execute(
        """INSERT INTO identity.principals (tenant_id, principal_token, ref_hash, ref_ciphertext, contact_ciphertext,
                                            preferred_locale, date_of_birth, is_minor, guardian_state, email_hash, mobile_hash)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           ON CONFLICT (tenant_id, ref_hash) DO NOTHING RETURNING *""",
        (tenant_id, crypto.new_token("pt"), crypto.lookup_hash(_tenant_key(cur, tenant_id), principal_ref),
         crypto.encrypt(tenant_id, principal_ref.encode()),
         crypto.encrypt_json(tenant_id, contact) if contact else None, locale, dob, is_minor,
         "pending" if is_minor else "not_required", eh, mh)).fetchone()
    if row is None:  # a concurrent request created the same principal first
        return get_or_create(cur, tenant_id, principal_ref, dob=dob, contact=contact, locale=locale)
    return row


def _check_principal_quota(cur: Cursor, tenant_id) -> None:
    t = cur.execute("SELECT max_principals FROM core.tenants WHERE tenant_id=%s", (tenant_id,)).fetchone()
    if t and t["max_principals"]:
        n = cur.execute("SELECT count(*) AS n FROM identity.principals WHERE tenant_id=%s AND erased_at IS NULL",
                        (tenant_id,)).fetchone()["n"]
        if n >= t["max_principals"]:
            raise Problem(429, "principal_quota_exceeded", "this tenant's plan allows no more Data Principals")


def touch_activity(cur: Cursor, tenant_id, token: str) -> None:
    cur.execute("UPDATE identity.principals SET last_activity_at=now() WHERE tenant_id=%s AND principal_token=%s",
                (tenant_id, token))


def shred(cur: Cursor, tenant_id, token: str) -> None:
    """Crypto-shred: remove the link between token and real identity. Ledger rows that reference
    the token remain as unlinkable proof of what was consented."""
    cur.execute("""UPDATE identity.principals
                      SET ref_ciphertext='\\x00', contact_ciphertext=NULL, date_of_birth=NULL, email_hash=NULL, mobile_hash=NULL,
                          ref_hash=decode(md5(random()::text) || md5(random()::text), 'hex'), erased_at=now()
                    WHERE tenant_id=%s AND principal_token=%s""", (tenant_id, token))


def contact_of(tenant_id, principal: dict) -> dict:
    blob = principal.get("contact_ciphertext")
    return crypto.decrypt_json(tenant_id, blob) if blob else {}


# ----------------------------------------------------------------- API
class ActivityIn(BaseModel):
    principal_ref: str
    kind: str = "login"


@router.post("/activity", status_code=202)
def record_activity(body: ActivityIn, caller: Caller = Depends(require("consent:write"))):
    """Apps report principal activity; resets inactivity clocks and cancels pending 48-hour erasures."""
    from dpdp.modules import lifecycle
    with db.tx(caller.tenant_id, caller.actor) as cur:
        p = resolve(cur, caller.tenant_id, body.principal_ref)
        if not p:
            raise Problem(404, "principal_not_found")
        touch_activity(cur, caller.tenant_id, p["principal_token"])
        cancelled = lifecycle.cancel_inactivity_erasures(cur, caller.tenant_id, p["principal_token"], caller.actor)
    return {"principal_token": p["principal_token"], "cancelled_erasures": cancelled}


class GuardianVerificationIn(BaseModel):
    child_ref: str
    guardian_ref: str
    relationship: str = Field(pattern="^(parent|lawful_guardian)$")
    method: str = Field(pattern="^(existing_verified_adult|digilocker_token|virtual_token|court_order|manual_review)$")
    evidence_ref: str = Field(min_length=3, description="Token id / DigiLocker reference / order number; never the document")
    verified: bool = True
    guardian_dob: date | None = None
    for_disability: bool = False


@router.post("/guardian-verifications", status_code=201)
def verify_guardian(body: GuardianVerificationIn, caller: Caller = Depends(require("consent:admin", "consent:write"))):
    """Record the outcome of verifying a parent (Rule 10) or a lawful guardian of a person with
    disability (Rule 11). The identity check itself is performed by a pluggable verifier
    (DigiLocker, virtual token issuer, existing adult account) that returns an evidence reference."""
    with db.tx(caller.tenant_id, caller.actor) as cur:
        child = resolve(cur, caller.tenant_id, body.child_ref)
        if not child:
            raise Problem(404, "principal_not_found", "child/person not registered")
        guardian = get_or_create(cur, caller.tenant_id, body.guardian_ref, dob=body.guardian_dob)
        if guardian["is_minor"]:
            raise Problem(422, "guardian_is_minor", "a guardian must be an adult")
        if body.method == "existing_verified_adult" and guardian["date_of_birth"] is None:
            raise Problem(422, "guardian_age_unknown", "existing adult account has no verified age")
        if body.for_disability and body.method not in ("court_order", "manual_review"):
            raise Problem(422, "disability_guardian_requires_order",
                          "Rule 11 requires a guardian appointed by a court or designated authority")
        status = "verified" if body.verified else "rejected"
        v = cur.execute(
            """INSERT INTO identity.guardian_verifications (tenant_id, child_token, guardian_token, relationship, method,
                                                            evidence_ref, status, verified_by)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (caller.tenant_id, child["principal_token"], guardian["principal_token"], body.relationship, body.method,
             body.evidence_ref, status, caller.actor)).fetchone()
        cur.execute("""UPDATE identity.principals SET guardian_state=%s, disability_guardianship=%s
                       WHERE tenant_id=%s AND principal_token=%s""",
                    (status, body.for_disability, caller.tenant_id, child["principal_token"]))
        audit.record(cur, caller.tenant_id, actor_type="service", actor_id=caller.actor,
                     action="guardian.verify", resource=f"principal:{child['principal_token']}",
                     details={"method": body.method, "status": status, "relationship": body.relationship})
    return {"verification_id": v["verification_id"], "status": status,
            "child_token": child["principal_token"], "guardian_token": guardian["principal_token"]}
