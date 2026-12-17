"""Data Principal self-service portal API (Sections 6(4), 11-14; Rules 3, 10, 14) and the processor
attestation portal.

Principals sign in with a one-time code sent to the email or mobile they gave the fiduciary. A session
lets them see and change consent per purpose, raise rights requests and grievances, nominate, and act
as a verified guardian for a child.
"""
from __future__ import annotations

import hmac
import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel, Field

from dpdp import regimes
from dpdp.core import audit, channels, crypto, db, notify
from dpdp.core.auth import PrincipalSession, issue_principal_session, principal_session
from dpdp.core.errors import Problem
from dpdp.modules import consent, identity, privacy, rights, verifiers

router = APIRouter(tags=["portal"])
log = logging.getLogger("dpdp.portal")

OTP_TTL = timedelta(minutes=10)
OTP_MAX_ATTEMPTS = 5
OTP_RATE = 5  # per principal per hour

notify.TEMPLATES.setdefault("otp", {"en-IN": {"subject": "Your {org} privacy portal code",
                                              "body": "Your one-time code is {code}. It expires in 10 minutes. "
                                                      "Do not share it with anyone."},
                                    "hi-IN": {"subject": "{org} गोपनीयता पोर्टल कोड",
                                              "body": "आपका वन-टाइम कोड {code} है। यह 10 मिनट में समाप्त हो जाएगा। इसे किसी के साथ साझा न करें।"}})


def _tenant(slug: str):
    with db.unscoped() as cur:
        tid = cur.execute("SELECT core.tenant_by_slug(%s) AS t", (slug,)).fetchone()["t"]
    if not tid:
        raise Problem(404, "tenant_not_found")
    return tid


def _session_for(slug: str, s: PrincipalSession):
    if _tenant(slug) != s.tenant_id:
        raise Problem(403, "wrong_tenant")
    return s


# ============================================================== OTP login
class LoginStart(BaseModel):
    identifier: str = Field(min_length=5, max_length=254, description="email or mobile number given to the fiduciary")


def _send_otp(kind: str, to: str, subject: str, text: str, locale: str) -> None:
    try:
        channels.send_now(kind, to, subject, text, "otp", locale)
    except Exception:  # noqa: BLE001 - never reveal delivery failures (or account existence) to the caller
        log.exception("OTP delivery failed")


@router.post("/v1/portal/{slug}/login/start")
def login_start(slug: str, body: LoginStart, background: BackgroundTasks):
    tid = _tenant(slug)
    challenge_id = uuid.uuid4()
    with db.tx(tid, "portal") as cur:
        p = identity.by_contact(cur, tid, body.identifier)
        recent = cur.execute("""SELECT count(*) AS n FROM identity.otp_challenges WHERE tenant_id=%s AND principal_token=%s
                                AND created_at > now() - interval '1 hour'""",
                             (tid, p["principal_token"])).fetchone()["n"] if p else 0
        # Over the hourly limit: silently send nothing, so the answer never differs for known identifiers.
        if p and recent < OTP_RATE:
            code = f"{secrets.randbelow(10**6):06d}"
            kind = "email" if "@" in body.identifier else "sms"
            cur.execute("""INSERT INTO identity.otp_challenges (challenge_id, tenant_id, principal_token, channel, code_hash,
                                                                expires_at) VALUES (%s,%s,%s,%s,%s,%s)""",
                        (challenge_id, tid, p["principal_token"], kind,
                         crypto.sha256(f"{challenge_id}:{code}".encode()), datetime.now(UTC) + OTP_TTL))
            org = cur.execute("SELECT legal_name FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()["legal_name"]
            rendered, used = notify.render("otp", p["preferred_locale"], {"org": org, "code": code})
            # Sent after the response, so response time does not reveal whether the identifier is known.
            background.add_task(_send_otp, kind, body.identifier.strip(), rendered["subject"], rendered["body"], used)
            audit.record(cur, tid, actor_type="principal", actor_id=f"principal:{p['principal_token']}",
                         action="portal.otp.sent", resource=f"principal:{p['principal_token']}", details={"channel": kind})
    # Same answer whether or not the identifier is known: no account enumeration.
    return {"challenge_id": str(challenge_id), "expires_in": int(OTP_TTL.total_seconds()),
            "detail": "If we hold data linked to this identifier, a code has been sent."}


class LoginVerify(BaseModel):
    challenge_id: uuid.UUID
    code: str = Field(pattern=r"^\d{6}$")


@router.post("/v1/portal/{slug}/login/verify")
def login_verify(slug: str, body: LoginVerify):
    tid = _tenant(slug)
    with db.tx(tid, "portal") as cur:
        ch = cur.execute("""SELECT * FROM identity.otp_challenges WHERE challenge_id=%s AND tenant_id=%s FOR UPDATE""",
                         (body.challenge_id, tid)).fetchone()
        if not ch or ch["consumed_at"] or ch["expires_at"] < datetime.now(UTC) or ch["attempts"] >= OTP_MAX_ATTEMPTS:
            raise Problem(401, "invalid_code")
        ok = hmac.compare_digest(bytes(ch["code_hash"]), crypto.sha256(f"{body.challenge_id}:{body.code}".encode()))
        cur.execute("UPDATE identity.otp_challenges SET attempts=attempts+1, consumed_at=CASE WHEN %s THEN now() END "
                    "WHERE challenge_id=%s", (ok, body.challenge_id))
        if not ok:
            audit.record(cur, tid, actor_type="principal", actor_id=f"principal:{ch['principal_token']}",
                         action="portal.login", resource=f"principal:{ch['principal_token']}", outcome="denied")
            return_problem = True
        else:
            return_problem = False
            identity.touch_activity(cur, tid, ch["principal_token"])
            audit.record(cur, tid, actor_type="principal", actor_id=f"principal:{ch['principal_token']}",
                         action="portal.login", resource=f"principal:{ch['principal_token']}")
    if return_problem:
        raise Problem(401, "invalid_code")
    token, exp = issue_principal_session(tid, ch["principal_token"])
    return {"session": token, "expires_at": exp}


# ============================================================== my data
@router.get("/v1/portal/{slug}/me")
def me(slug: str, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    with db.tx(s.tenant_id, s.actor) as cur:
        p = identity.by_token(cur, s.tenant_id, s.principal_token)
        consents = cur.execute("""SELECT p.code AS purpose, p.title, p.is_essential, p.data_categories, st.status, st.updated_at,
                                         a.source, a.consent_manager_code
                                  FROM consent.purposes p
                                  LEFT JOIN consent.consent_state st ON st.purpose_id=p.purpose_id AND st.principal_token=%s
                                  LEFT JOIN consent.consent_artifacts a ON a.artifact_id = st.artifact_id
                                  WHERE p.tenant_id=%s AND p.active AND p.lawful_basis='consent' ORDER BY p.title""",
                               (s.principal_token, s.tenant_id)).fetchall()
        legit = cur.execute("""SELECT code AS purpose, title, legitimate_use_clause FROM consent.purposes
                               WHERE tenant_id=%s AND active AND lawful_basis='legitimate_use'""", (s.tenant_id,)).fetchall()
        reqs = cur.execute("""SELECT request_id, reference_no, type, status, received_at, due_at, closed_at, outcome
                              FROM rights.requests WHERE tenant_id=%s AND principal_token=%s ORDER BY received_at DESC""",
                           (s.tenant_id, s.principal_token)).fetchall()
        nominee = cur.execute("""SELECT nomination_id, status, created_at FROM rights.nominations WHERE tenant_id=%s
                                 AND principal_token=%s AND status='active'""", (s.tenant_id, s.principal_token)).fetchone()
        children = cur.execute("""SELECT DISTINCT child_token FROM identity.guardian_verifications WHERE tenant_id=%s
                                  AND guardian_token=%s AND status='verified'""", (s.tenant_id, s.principal_token)).fetchall()
        t = cur.execute("SELECT legal_name, dpo_contact FROM core.tenants WHERE tenant_id=%s", (s.tenant_id,)).fetchone()
        codes = regimes.for_tenant(cur, s.tenant_id)
        other = cur.execute("""SELECT code AS purpose, title, lawful_basis, basis_note FROM consent.purposes
                               WHERE tenant_id=%s AND active AND lawful_basis NOT IN ('consent','legitimate_use')
                               ORDER BY title""", (s.tenant_id,)).fetchall()
        opt = privacy.active_opt_outs(cur, s.tenant_id, s.principal_token)
    primary = regimes.get(regimes.primary(codes))
    out = {"data_fiduciary": t["legal_name"], "dpo_contact": t["dpo_contact"], "locale": p["preferred_locale"],
           "is_minor": p["is_minor"], "consents": consents, "legitimate_uses": legit, "requests": reqs,
           "nomination": nominee, "children": [c["child_token"] for c in children]}
    if [c for c in codes if regimes.is_privacy(c)] != ["dpdp"]:  # DPDP-only organisations see what they saw before
        out.update({"regimes": codes, "regulator": primary["regulator"], "other_bases": other,
                    "rights": [{"type": k, "label": v["label"]} for k, v in primary["rights"].items()],
                    "privacy_choices": {"available": regimes.honours_gpc(codes),
                                        "sale_share": any(o["kind"] == "sale_share" for o in opt),
                                        "sensitive": any(o["kind"] == "sensitive" for o in opt),
                                        "opt_outs": opt}})
    return out


class ChoiceIn(BaseModel):
    kind: Literal["sale_share", "sensitive"]
    opted_out: bool
    gpc: bool = Field(False, description="set by the portal when the browser sends Global Privacy Control")


@router.post("/v1/portal/{slug}/me/privacy-choices")
def my_privacy_choice(slug: str, body: ChoiceIn, s: PrincipalSession = Depends(principal_session)):
    """Do Not Sell or Share / Limit Sensitive. No identity verification is needed to opt out (Regs 7026(c))."""
    _session_for(slug, s)
    with db.tx(s.tenant_id, s.actor) as cur:
        codes = regimes.for_tenant(cur, s.tenant_id)
        regime = next((c for c in codes if regimes.get(c).get("honours_gpc")), None)
        if not regime:
            raise Problem(404, "not_available")
        if body.opted_out:
            privacy.record_opt_out(cur, s.tenant_id, s.principal_token, body.kind, regime=regime,
                                   source="gpc" if body.gpc else "portal", actor=s.actor)
        else:
            privacy.revoke_opt_out(cur, s.tenant_id, s.principal_token, body.kind, source="portal", actor=s.actor)
        opt = privacy.active_opt_outs(cur, s.tenant_id, s.principal_token)
    return {"sale_share": any(o["kind"] == "sale_share" for o in opt),
            "sensitive": any(o["kind"] == "sensitive" for o in opt), "opt_outs": opt}


class WithdrawIn(BaseModel):
    purposes: list[str] | Literal["all"]


@router.post("/v1/portal/{slug}/me/consents/withdraw")
def my_withdraw(slug: str, body: WithdrawIn, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    with db.tx(s.tenant_id, s.actor) as cur:
        out = consent.withdraw_purposes(cur, s.tenant_id, s.principal_token,
                                        None if body.purposes == "all" else list(body.purposes),
                                        actor=s.actor, channel="portal")
    return {"withdrawn": out}


class GrantIn(BaseModel):
    notice_code: str
    purposes: list[str]
    locale: str = "en-IN"
    child_token: str | None = Field(None, description="set when a verified guardian consents for a child")


@router.post("/v1/portal/{slug}/me/consents/grant")
def my_grant(slug: str, body: GrantIn, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    tid = s.tenant_id
    with db.tx(tid, s.actor) as cur:
        target, source, gtoken, ver_id = s.principal_token, "direct", None, None
        if body.child_token:
            v = cur.execute("""SELECT verification_id FROM identity.guardian_verifications WHERE tenant_id=%s AND child_token=%s
                               AND guardian_token=%s AND status='verified' ORDER BY created_at DESC LIMIT 1""",
                            (tid, body.child_token, s.principal_token)).fetchone()
            if not v:
                raise Problem(403, "not_verified_guardian")
            target, source, gtoken, ver_id = body.child_token, "guardian", s.principal_token, v["verification_id"]
        pr = identity.by_token(cur, tid, target)
        if pr["is_minor"] and not body.child_token:
            raise Problem(403, "guardian_required")
        nv = cur.execute("SELECT * FROM consent.notice_versions WHERE tenant_id=%s AND notice_code=%s AND status='published'",
                         (tid, body.notice_code)).fetchone()
        if not nv:
            raise Problem(404, "notice_not_found")
        out = []
        for code in body.purposes:
            p = consent.purpose_by_code(cur, tid, code)
            if pr["is_minor"] and consent.MINOR_BLOCKED_TAGS & set(p["tags"]) and not p["child_exemption"]:
                raise Problem(422, "minor_restricted_purpose", code)
            item = cur.execute("""SELECT item_hash FROM consent.notice_items WHERE notice_version_id=%s AND purpose_id=%s
                                  ORDER BY (locale=%s) DESC, (locale='en-IN') DESC LIMIT 1""",
                               (nv["notice_version_id"], p["purpose_id"], body.locale)).fetchone()
            if not item:
                raise Problem(422, "purpose_not_in_notice", code)
            art = consent.append_artifact(cur, tid, principal_token=target, purpose=p, status="granted", locale=body.locale,
                                          source=source, captured_via="portal", occurred_at=datetime.now(UTC),
                                          actor=s.actor, notice_version_id=nv["notice_version_id"],
                                          notice_item_hash=bytes(item["item_hash"]), guardian_token=gtoken,
                                          guardian_verification_id=ver_id)
            out.append({"purpose": code, "artifact_id": str(art["artifact_id"]), "consent_seq": art["consent_seq"]})
        if body.child_token:
            cur.execute("UPDATE identity.principals SET guardian_state='verified' WHERE tenant_id=%s AND principal_token=%s",
                        (tid, target))
    return {"granted": out}


class MyRequestIn(BaseModel):
    type: rights.RequestType
    regime: str | None = None
    details: dict = {}
    locale: str = "en-IN"


@router.post("/v1/portal/{slug}/me/requests", status_code=201)
def my_request(slug: str, body: MyRequestIn, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    with db.tx(s.tenant_id, s.actor) as cur:
        p = identity.by_token(cur, s.tenant_id, s.principal_token)
        req = rights.RequestIn(principal_ref="(session)", type=body.type, details=body.details, channel="portal",
                               locale=body.locale, regime=body.regime)
        return rights.create_for_principal(cur, s.tenant_id, p, req, s.actor)


@router.get("/v1/portal/{slug}/me/requests/{request_id}")
def my_request_status(slug: str, request_id: uuid.UUID, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    with db.tx(s.tenant_id, s.actor) as cur:
        v = rights._view(cur, request_id)
        if v["principal_token"] != s.principal_token:
            raise Problem(404, "request_not_found")
        return {k: v[k] for k in ("reference_no", "type", "status", "received_at", "due_at", "closed_at", "outcome")}


# ============================================================== guardian verification
class GuardianStart(BaseModel):
    child_ref: str = Field(description="the child's account identifier as shown in the app's guardian request")
    relationship: Literal["parent", "lawful_guardian"] = "parent"
    method: Literal["digilocker", "virtual_token", "mock"] = "digilocker"
    token: str | None = None


@router.post("/v1/portal/{slug}/me/guardian/verify")
def guardian_verify(slug: str, body: GuardianStart, s: PrincipalSession = Depends(principal_session)):
    _session_for(slug, s)
    v = verifiers.get(body.method)
    if not v:
        raise Problem(422, "verifier_unavailable", f"{body.method} is not configured on this installation")
    tid = s.tenant_id
    with db.tx(tid, s.actor) as cur:
        child = identity.resolve(cur, tid, body.child_ref) or identity.by_token(cur, tid, body.child_ref)
        if not child or not (child["is_minor"] or child["disability_guardianship"]):
            raise Problem(404, "child_not_found")
        me_ = identity.by_token(cur, tid, s.principal_token)
        if me_["is_minor"]:
            raise Problem(422, "guardian_is_minor")
        state = secrets.token_urlsafe(24)
        cur.execute("""INSERT INTO identity.verification_sessions (state, tenant_id, guardian_token, child_token, relationship,
                                                                   method, expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                    (state, tid, s.principal_token, child["principal_token"], body.relationship, v.method,
                     datetime.now(UTC) + timedelta(minutes=15)))
    if body.method == "virtual_token":
        return _finish_verification(state, v.complete({"token": body.token or ""}))
    return {"redirect_url": v.start(state), "state": state}


def _finish_verification(state: str, result: verifiers.Result) -> dict:
    with db.unscoped() as cur:
        tid = cur.execute("SELECT identity.verification_session_tenant(%s) AS t", (state,)).fetchone()["t"]
    if not tid:
        raise Problem(400, "verification_expired")
    with db.tx(tid, "verifier") as cur:
        vs = cur.execute("SELECT * FROM identity.verification_sessions WHERE state=%s FOR UPDATE", (state,)).fetchone()
        cur.execute("UPDATE identity.verification_sessions SET completed_at=now() WHERE state=%s", (state,))
        ok = result.verified and result.adult
        if vs["relationship"] == "lawful_guardian":
            ok = False  # Rule 11 needs an appointment order: routed to manual review by the DPO team
        status = "verified" if ok else "rejected"
        cur.execute("""INSERT INTO identity.guardian_verifications (tenant_id, child_token, guardian_token, relationship, method,
                                                                    evidence_ref, status, verified_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,'verifier')""",
                    (tid, vs["child_token"], vs["guardian_token"], vs["relationship"], vs["method"],
                     result.evidence_ref or "none", status))
        audit.record(cur, tid, actor_type="principal", actor_id=f"principal:{vs['guardian_token']}",
                     action="guardian.verify", resource=f"principal:{vs['child_token']}",
                     outcome="success" if ok else "denied",
                     details={"method": vs["method"], "adult": result.adult, "detail": result.detail,
                              "manual_review": vs["relationship"] == "lawful_guardian"})
    return {"status": status, "child_token": vs["child_token"],
            "next": "grant consent for the child at /me/consents/grant with child_token" if ok else
            ("a lawful guardian appointment is reviewed by the privacy team" if vs["relationship"] == "lawful_guardian"
             else "verification failed")}


@router.get("/v1/portal/verifiers/digilocker/callback")
def digilocker_callback(request: Request):
    params = dict(request.query_params)
    v = verifiers.get("digilocker")
    if not v:
        raise Problem(422, "verifier_unavailable")
    return _finish_verification(params.get("state", ""), v.complete(params))


@router.get("/v1/portal/mock-verifier")
def mock_verifier(state: str, adult: str = "true"):
    v = verifiers.get("mock")
    if not v:
        raise Problem(404, "not_found")
    return _finish_verification(state, v.complete({"state": state, "adult": adult}))


# ============================================================== processor attestation portal
ATTESTATION_QUESTIONS = [
    ("encryption_at_rest", "Personal data we process for you is encrypted at rest (AES-256 or equivalent)."),
    ("tls_in_transit", "All transfers use TLS 1.2 or higher (TLS 1.3 preferred)."),
    ("mfa_admin_access", "Administrative access requires multi-factor authentication."),
    ("access_logs_1y", "Access logs are kept for at least one year and reviewed."),
    ("breach_notice_sla", "We notify you of any personal data breach within the agreed hours."),
    ("erasure_on_instruction", "We erase data on your instruction and return a receipt, including from backups on expiry."),
    ("subprocessors_approved", "We use only the sub-processors you have approved."),
    ("data_in_india", "Data is stored and processed only in the locations listed in our agreement."),
    ("staff_training", "Staff handling your data are trained on confidentiality annually."),
]


def _attestation(token: str):
    with db.unscoped() as cur:
        row = cur.execute("SELECT * FROM vendor.attestation_by_token(%s)", (crypto.sha256(token.encode()),)).fetchone()
    if not row:
        raise Problem(404, "link_invalid_or_expired")
    return row


@router.get("/v1/vendor-portal/attestations/{token}")
def attestation_form(token: str):
    a = _attestation(token)
    with db.tx(a["tenant_id"], "vendor-portal") as cur:
        r = cur.execute("""SELECT a.campaign, a.due_on, p.legal_name AS processor, t.legal_name AS fiduciary
                           FROM vendor.attestations a JOIN vendor.processors p USING (processor_id)
                           JOIN core.tenants t ON t.tenant_id = a.tenant_id WHERE a.attestation_id=%s""",
                        (a["attestation_id"],)).fetchone()
    return {**r, "questions": [{"id": q, "text": t} for q, t in ATTESTATION_QUESTIONS]}


class AttestationAnswers(BaseModel):
    answers: dict[str, bool]
    signed_by_name: str
    signed_by_email: str
    comments: str = ""


@router.post("/v1/vendor-portal/attestations/{token}")
def attestation_submit(token: str, body: AttestationAnswers):
    a = _attestation(token)
    missing = [q for q, _ in ATTESTATION_QUESTIONS if q not in body.answers]
    if missing:
        raise Problem(422, "unanswered", missing=missing)
    with db.tx(a["tenant_id"], "vendor-portal") as cur:
        cur.execute("""UPDATE vendor.attestations SET status='submitted', answers=%s, submitted_at=now(),
                              access_token_hash=NULL WHERE attestation_id=%s RETURNING processor_id""",
                    (crypto.canonical_json({**body.model_dump()}).decode(), a["attestation_id"]))
        failed = [k for k, v in body.answers.items() if v is False]
        cur.execute("""UPDATE vendor.processors SET risk_score = greatest(0, least(100, risk_score + %s))
                       WHERE processor_id=(SELECT processor_id FROM vendor.attestations WHERE attestation_id=%s)""",
                    (5 * len(failed) - 10, a["attestation_id"]))
        audit.record(cur, a["tenant_id"], actor_type="processor", actor_id=body.signed_by_email, action="attestation.submit",
                     resource=f"attestation:{a['attestation_id']}", details={"failed_controls": failed})
    return {"status": "submitted", "failed_controls": failed}
