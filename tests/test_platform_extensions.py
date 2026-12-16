import base64
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from conftest import OWNER_DSN, consent_body
from dpdp.core import channels, crypto


class Capture:
    def __init__(self):
        self.sent = []

    def send(self, to, subject, body, template, locale):
        self.sent.append({"to": to, "subject": subject, "body": body, "template": template, "locale": locale})
        return "captured"


@pytest.fixture()
def mailbox():
    email, sms = Capture(), Capture()
    channels.set_channel("email", email)
    channels.set_channel("sms", sms)
    yield email, sms
    channels.set_channel("email", None)
    channels.set_channel("sms", None)


def _login(api, identifier, mailbox):
    r = api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": identifier}).json()
    code = mailbox.sent[-1]["body"].split("code is ")[1][:6]
    v = api.c.post(f"/v1/portal/{api.slug}/login/verify", json={"challenge_id": r["challenge_id"], "code": code})
    assert v.status_code == 200, v.text
    return {"Authorization": f"Bearer {v.json()['session']}"}


def test_portal_otp_consent_and_requests(seeded, mailbox):
    api = seeded
    email, _ = mailbox
    api.post("/v1/consent", json=consent_body(api, ref="portal_user"))
    unknown = api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": "nobody@x.example"}).json()
    assert "challenge_id" in unknown and not email.sent  # same response, no code sent
    start = api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": "Portal_User@mail.example"}).json()
    bad = api.c.post(f"/v1/portal/{api.slug}/login/verify", json={"challenge_id": start["challenge_id"], "code": "000000"})
    assert bad.status_code == 401
    h = _login(api, "portal_user@mail.example", email)
    me = api.c.get(f"/v1/portal/{api.slug}/me", headers=h).json()
    st = {c["purpose"]: c["status"] for c in me["consents"]}
    assert st["marketing_email"] == "granted" and me["legitimate_uses"][0]["purpose"] == "fraud_prevention"
    api.c.post(f"/v1/portal/{api.slug}/me/consents/withdraw", headers=h, json={"purposes": ["marketing_email"]})
    assert api.get("/v1/consent/verify", params={"principal_ref": "portal_user", "purpose": "marketing_email"}).json()["reason"] == "withdrawn"
    g = api.c.post(f"/v1/portal/{api.slug}/me/consents/grant", headers=h,
                   json={"notice_code": "web_signup", "purposes": ["marketing_email"]})
    assert g.status_code == 200, g.text
    r = api.c.post(f"/v1/portal/{api.slug}/me/requests", headers=h,
                   json={"type": "grievance", "details": {"subject": "Too many emails"}})
    assert r.status_code == 201, r.text
    s = api.c.get(f"/v1/portal/{api.slug}/me/requests/{r.json()['request_id']}", headers=h).json()
    assert s["status"] == "in_progress"
    # another tenant's session is rejected
    assert api.c.get("/v1/portal/doesnotexist/me", headers=h).status_code == 404


def test_guardian_flow_via_portal(seeded, mailbox):
    api = seeded
    email, _ = mailbox
    child = consent_body(api, ref="kid_portal", decisions=[{"purpose": "order_fulfilment", "status": "granted"}],
                         age_assertion={"declared_dob": "2014-02-02"})
    assert api.post("/v1/consent", json=child).status_code == 202
    api.post("/v1/consent", json=consent_body(api, ref="mum_portal", age_assertion={"declared_dob": "1984-01-01"}))
    h = _login(api, "mum_portal@mail.example", email)
    r = api.c.post(f"/v1/portal/{api.slug}/me/guardian/verify", headers=h,
                   json={"child_ref": "kid_portal", "method": "mock"}).json()
    done = api.c.get(r["redirect_url"]).json()
    assert done["status"] == "verified"
    g = api.c.post(f"/v1/portal/{api.slug}/me/consents/grant", headers=h,
                   json={"notice_code": "web_signup", "purposes": ["order_fulfilment"], "child_token": done["child_token"]})
    assert g.status_code == 200, g.text
    assert api.get("/v1/consent/verify", params={"principal_ref": "kid_portal", "purpose": "order_fulfilment"}).json()["decision"] == "allow"
    bad = api.c.post(f"/v1/portal/{api.slug}/me/consents/grant", headers=h,
                     json={"notice_code": "web_signup", "purposes": ["personalised_ads"], "child_token": done["child_token"]})
    assert bad.json()["title"] == "minor_restricted_purpose"


def test_virtual_token_verifier(monkeypatch):
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from dpdp.modules import verifiers
    sk = Ed25519PrivateKey.generate()
    pem = sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setenv("DPDP_AGE_TOKEN_PUBLIC_KEY_PEM", pem)
    monkeypatch.setenv("DPDP_AGE_TOKEN_ISSUER", "https://age.example.gov.in")
    v = verifiers.get("virtual_token")
    tok = jwt.encode({"iss": "https://age.example.gov.in", "exp": int(time.time()) + 60, "age_over_18": True, "jti": "t1"},
                     sk, algorithm="EdDSA")
    assert v.complete({"token": tok}).adult
    assert not v.complete({"token": tok[:-4] + "AAAA"}).verified


def test_digilocker_verifier_parses_dob(monkeypatch):
    from dpdp.modules import verifiers
    for k in ("AUTHORIZE_URL", "TOKEN_URL", "USERINFO_URL", "CLIENT_ID", "REDIRECT_URI"):
        monkeypatch.setenv(f"DPDP_DIGILOCKER_{k}", f"https://dl.example/{k.lower()}")
    calls = []

    def http(method, url, data=None, headers=None):
        calls.append(url)
        return {"access_token": "at"} if url.endswith("token_url") else {"digilockerid": "abc", "dob": "02011980"}
    v = verifiers.DigiLockerVerifier(http=http)
    assert v.start("st").startswith("https://dl.example/authorize_url?")
    r = v.complete({"code": "c"})
    assert r.verified and r.adult and r.evidence_ref == "digilocker:abc"


def test_oidc_staff_login_requires_mfa(seeded, monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    from dpdp.core import auth
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    class FakeJwks:
        def get_signing_key_from_jwt(self, token):
            return type("K", (), {"key": key.public_key()})()
    auth.set_jwks_client(FakeJwks())
    monkeypatch.setenv("DPDP_OIDC_ISSUER", "https://sso.example.in/realms/acme")
    base = {"iss": "https://sso.example.in/realms/acme", "aud": "dpdp-platform", "sub": "u-1", "iat": int(time.time()),
            "exp": int(time.time()) + 300, "preferred_username": "dpo.asha", "dpdp_tenant": seeded.slug,
            "realm_access": {"roles": ["dpo"]}}
    try:
        ok = jwt.encode({**base, "amr": ["pwd", "otp"]}, key, algorithm="RS256")
        r = seeded.c.get("/v1/dashboard", headers={"Authorization": f"Bearer {ok}"})
        assert r.status_code == 200, r.text
        nomfa = jwt.encode({**base, "amr": ["pwd"]}, key, algorithm="RS256")
        assert seeded.c.get("/v1/dashboard", headers={"Authorization": f"Bearer {nomfa}"}).json()["title"] == "mfa_required"
        auditor = jwt.encode({**base, "amr": ["otp"], "realm_access": {"roles": ["auditor"]}}, key, algorithm="RS256")
        assert seeded.c.post("/v1/purposes", json={}, headers={"Authorization": f"Bearer {auditor}"}).status_code == 403
        ev = seeded.get("/v1/audit/events", params={"action": "dpia*"})
        assert ev.status_code == 200
    finally:
        auth.set_jwks_client(None)


def test_vault_transit_provider_roundtrip():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from dpdp.core.kms import VaultTransitProvider
    kek, sk = AESGCM.generate_key(256), Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def http(method, path, body):  # minimal fake of Vault's transit API
        if "/encrypt/" in path:
            pt = base64.b64decode(body["plaintext"])
            n = b"\x00" * 12
            return {"data": {"ciphertext": "vault:v2:" + base64.b64encode(AESGCM(kek).encrypt(n, pt, None)).decode()}}
        if "/decrypt/" in path:
            ct = base64.b64decode(body["ciphertext"].split(":")[2])
            return {"data": {"plaintext": base64.b64encode(AESGCM(kek).decrypt(b"\x00" * 12, ct, None)).decode()}}
        if "/sign/" in path:
            return {"data": {"signature": "vault:v1:" + base64.b64encode(sk.sign(base64.b64decode(body["input"]))).decode()}}
        if "/keys/" in path:
            return {"data": {"latest_version": 1, "keys": {"1": {"public_key": base64.b64encode(pub).decode()}}}}
    v = VaultTransitProvider("https://vault.internal:8200", "dpdp-kek", "dpdp-signing", token="t", http=http)
    w, ref = v.wrap(b"k" * 32, b"ctx")
    assert ref == "vault:transit/dpdp-kek:v2" and v.unwrap(w, ref, b"ctx") == b"k" * 32
    sig = v.sign(b"hello")
    assert v.verify(b"hello", sig) and not v.verify(b"hellO", sig)
    assert "BEGIN PUBLIC KEY" in v.public_key_pem()


def test_dek_rotation_keeps_old_data_readable(api):
    old = crypto.encrypt(api.tenant_id, b"before")
    assert api.post("/v1/admin/keys/rotate").json()["active_version"] == 2
    new = crypto.encrypt(api.tenant_id, b"after")
    assert old[1:3] != new[1:3]
    assert crypto.decrypt(api.tenant_id, old) == b"before" and crypto.decrypt(api.tenant_id, new) == b"after"
    assert api.post("/v1/admin/keys/rewrap").json()["rewrapped"] == 2
    crypto._DEK_CACHE.clear()
    assert crypto.decrypt(api.tenant_id, old) == b"before"


def test_worm_export_with_object_lock(seeded, monkeypatch):
    import boto3
    from moto import mock_aws

    from dpdp import worker
    from dpdp.core import worm
    with mock_aws():
        s3 = boto3.client("s3", region_name="ap-south-1")
        s3.create_bucket(Bucket="audit-worm", ObjectLockEnabledForBucket=True,
                         CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
        worm.set_client(s3)
        monkeypatch.setenv("DPDP_WORM_BUCKET", "audit-worm")
        try:
            seeded.post("/v1/consent", json=consent_body(seeded, ref="worm_1"))
            rep = worker.run_once(checkpoint=True, sender=lambda *a: None)[str(seeded.tenant_id)]
            w = rep["checkpoint"]["worm"]
            head = s3.head_object(Bucket="audit-worm", Key=w["key"])
            assert head["ObjectLockMode"] == "COMPLIANCE"
            doc = json.loads(s3.get_object(Bucket="audit-worm", Key=w["key"])["Body"].read())
            assert len(doc["leaves"]) == rep["checkpoint"]["to_seq"]
            assert crypto.merkle_root([bytes.fromhex(h) for _, h in doc["leaves"]]).hex() == doc["merkle_root"]
        finally:
            worm.set_client(None)


def test_notifications_are_delivered(seeded, mailbox):
    from dpdp import worker
    email, _ = mailbox
    seeded.post("/v1/consent", json=consent_body(seeded, ref="notify_me"))
    seeded.post("/v1/rights/requests", json={"principal_ref": "notify_me", "type": "access"})
    rep = worker.run_once(checkpoint=False, sender=lambda *a: None)[str(seeded.tenant_id)]
    assert rep["messages_sent"] >= 1
    assert any(m["template"] == "dsar_ack" and m["to"] == "notify_me@mail.example" for m in email.sent)


def test_attestation_link_flow(seeded):
    api = seeded
    camp = api.post("/v1/attestations/campaigns", json={"campaign": "annual-2027", "due_on": "2027-03-31"}).json()
    token = camp["links"][0]["url"].rsplit("/", 1)[1]
    form = api.c.get(f"/v1/vendor-portal/attestations/{token}").json()
    assert form["processor"] == "Mailer Co Pvt Ltd" and len(form["questions"]) == 9
    answers = {q["id"]: True for q in form["questions"]}
    answers["data_in_india"] = False
    r = api.c.post(f"/v1/vendor-portal/attestations/{token}", json={"answers": answers, "signed_by_name": "R K",
                                                                       "signed_by_email": "rk@mailer.example"})
    assert r.json()["failed_controls"] == ["data_in_india"]
    assert api.c.get(f"/v1/vendor-portal/attestations/{token}").status_code == 404  # single use


def test_s3_and_csv_discovery(tmp_path):
    import boto3
    from moto import mock_aws

    from dpdp.modules import discovery
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="lake")
        s3.put_object(Bucket="lake", Key="exports/customers.csv",
                      Body="name,mobile,pan\nAsha,9876543210,ABCPE1234F\nRavi,9123456780,ABCPR1234K\n")
        s3.put_object(Bucket="lake", Key="events/e.ndjson", Body='{"user": {"email": "a@b.in"}}\n{"user": {"email": "c@d.in"}}\n')
        found = {(f["locator"], f["pii_type"]) for f in discovery.scan_s3("lake", s3=s3)}
    assert ("s3://lake/exports/#mobile", "mobile_in") in found and ("s3://lake/exports/#pan", "pan") in found
    assert ("s3://lake/events/#user.email", "email") in found
    p = tmp_path / "workers.csv"
    p.write_text("employee_id,personal_email,aadhaar\n1,x@y.in,234123412346\n")
    types = {f["pii_type"] for f in discovery.scan_csv_export(str(p), "hr")}
    assert {"email", "aadhaar"} <= types
