from conftest import consent_body


def test_record_verify_withdraw(seeded):
    api = seeded
    r = api.post("/v1/consent", json=consent_body(api))
    assert r.status_code == 201, r.text
    body = r.json()
    assert {a["purpose"]: a["status"] for a in body["artifacts"]} == {
        "order_fulfilment": "granted", "marketing_email": "granted", "personalised_ads": "denied"}
    # receipt signature verifies
    assert api.c.post("/v1/consent/receipts/verify", json={"receipt_signature": body["receipt_signature"]}).json()["valid"]

    v = api.get("/v1/consent/verify", params={"principal_ref": "cust_1", "purpose": "marketing_email"}).json()
    assert v["decision"] == "allow" and v["consent_seq"] == 1
    assert api.get("/v1/consent/verify", params={"principal_ref": "cust_1", "purpose": "personalised_ads"}).json()["reason"] == "no_consent"
    assert api.get("/v1/consent/verify", params={"principal_ref": "nobody", "purpose": "marketing_email"}).json()["decision"] == "deny"
    # legitimate use needs no consent
    assert api.get("/v1/consent/verify", params={"principal_ref": "nobody", "purpose": "fraud_prevention"}).json()["basis"] == "legitimate_use"

    w = api.post("/v1/consent/withdraw", json={"principal_ref": "cust_1", "purposes": ["marketing_email"]})
    assert w.status_code == 200, w.text
    wd = w.json()["withdrawn"][0]
    assert {c["consumer"] for c in wd["halt_ack_required"]} == {"crm", "mailer-hook"}
    v2 = api.get("/v1/consent/verify", params={"principal_ref": "cust_1", "purpose": "marketing_email"}).json()
    assert v2["decision"] == "deny" and v2["reason"] == "withdrawn" and v2["consent_seq"] == 2
    # historical decision before withdrawal was allow
    hist = api.get("/v1/consent/verify", params={"principal_ref": "cust_1", "purpose": "marketing_email",
                                                 "at": body["recorded_at"]}).json()
    assert hist["decision"] == "allow"

    st = api.get(f"/v1/consent/withdrawals/{wd['artifact_id']}").json()
    assert st["all_halted"] is False
    api.post(f"/v1/consent/withdrawals/{wd['artifact_id']}/ack", json={"subscriber_code": "crm"})
    api.post(f"/v1/consent/withdrawals/{wd['artifact_id']}/ack", json={"subscriber_code": "mailer-hook"})
    assert api.get(f"/v1/consent/withdrawals/{wd['artifact_id']}").json()["all_halted"] is True

    h = api.get("/v1/consent/history", params={"principal_ref": "cust_1"}).json()
    assert all(c["valid"] for c in h["chains"].values())
    assert len(h["artifacts"]) == 4


def test_notice_hash_and_essential_rules(seeded):
    api = seeded
    bad = consent_body(api)
    bad["notice"]["content_hash"] = "sha256:" + "0" * 64
    assert api.post("/v1/consent", json=bad).json()["title"] == "notice_mismatch"
    ess = consent_body(api, decisions=[{"purpose": "order_fulfilment", "status": "denied"}])
    assert api.post("/v1/consent", json=ess).json()["title"] == "essential_purpose"
    lu = consent_body(api, decisions=[{"purpose": "fraud_prevention", "status": "granted"}])
    assert api.post("/v1/consent", json=lu).json()["title"] == "not_a_consent_purpose"


def test_notice_requires_all_locales(api):
    api.post("/v1/purposes", json={"code": "newsletter", "title": "Newsletter", "data_categories": ["contact"]})
    from conftest import ITEM
    api.post("/v1/notices", json={"notice_code": "nl_notice", "items": [{"purpose": "newsletter", "locale": "en-IN", "body": ITEM}]})
    r = api.post("/v1/notices/nl_notice/versions/1/publish", json={})
    assert r.status_code == 422 and len(r.json()["missing"]["newsletter"]) == 22
    r = api.post("/v1/notices/nl_notice/versions/1/publish",
                 json={"locale_waiver": {"reason": "pilot in English only", "approved_by": "dpo@x"}})
    assert r.status_code == 200
    pub = api.c.get(f"/v1/public/{api.slug}/notices/nl_notice", params={"locale": "ur-IN"}).json()
    assert pub["direction"] == "rtl" and pub["items"][0]["fallback"] is True


def test_children_need_guardian_and_block_profiling(seeded):
    api = seeded
    child = consent_body(api, ref="kid_1", decisions=[{"purpose": "order_fulfilment", "status": "granted"}],
                         age_assertion={"declared_dob": "2015-05-01"})
    r = api.post("/v1/consent", json=child)
    assert r.status_code == 202 and r.json()["state"] == "pending_guardian"
    assert api.get("/v1/consent/verify", params={"principal_ref": "kid_1", "purpose": "order_fulfilment"}).json()["reason"] == "guardian_consent_pending"

    g = api.post("/v1/principals/guardian-verifications", json={
        "child_ref": "kid_1", "guardian_ref": "parent_1", "relationship": "parent", "method": "digilocker_token",
        "evidence_ref": "DL-TOKEN-123", "guardian_dob": "1985-01-01"})
    assert g.status_code == 201, g.text
    r = api.post("/v1/consent", json={**child, "guardian_ref": "parent_1"})
    assert r.status_code == 201, r.text
    assert api.get("/v1/consent/verify", params={"principal_ref": "kid_1", "purpose": "order_fulfilment"}).json()["decision"] == "allow"
    ads = {**child, "guardian_ref": "parent_1", "decisions": [{"purpose": "personalised_ads", "status": "granted"}]}
    assert api.post("/v1/consent", json=ads).json()["title"] == "minor_restricted_purpose"
    assert api.get("/v1/consent/verify", params={"principal_ref": "kid_1", "purpose": "personalised_ads"}).json()["reason"] == "minor_restricted_purpose"


def test_disability_guardian_requires_order(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="pwd_1"))
    r = api.post("/v1/principals/guardian-verifications", json={
        "child_ref": "pwd_1", "guardian_ref": "g_2", "relationship": "lawful_guardian", "method": "digilocker_token",
        "evidence_ref": "X-1", "for_disability": True, "guardian_dob": "1970-01-01"})
    assert r.json()["title"] == "disability_guardian_requires_order"
