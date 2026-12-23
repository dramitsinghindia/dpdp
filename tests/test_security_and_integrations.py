import json
import uuid
from datetime import UTC, datetime

import psycopg
import pytest
from conftest import APP_DSN, OWNER_DSN, consent_body

from dpdp.core import crypto


def test_tenant_isolation_via_rls(seeded, client):
    import conftest
    other_t, other_key = conftest._tenant(f"o{uuid.uuid4().hex[:8]}")
    seeded.post("/v1/consent", json=consent_body(seeded, ref="iso_1"))
    h = {"Authorization": f"Bearer {other_key}"}
    assert client.get("/v1/purposes", headers=h).json() == []
    assert client.get("/v1/consent/verify", headers=h,
                      params={"principal_ref": "iso_1", "purpose": "marketing_email"}).json()["reason"] == "unknown_purpose"
    # direct SQL as the app role with no tenant set sees nothing
    with psycopg.connect(APP_DSN) as c:
        assert c.execute("SELECT count(*) FROM consent.consent_artifacts").fetchone()[0] == 0
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(other_t["tenant_id"]),))
        assert c.execute("SELECT count(*) FROM consent.consent_artifacts").fetchone()[0] == 0


def test_ledger_and_audit_are_append_only(seeded):
    seeded.post("/v1/consent", json=consent_body(seeded, ref="imm_1"))
    with psycopg.connect(APP_DSN) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(seeded.tenant_id),))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("UPDATE consent.consent_artifacts SET status='granted'")
    with psycopg.connect(APP_DSN) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(seeded.tenant_id),))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("DELETE FROM audit.events")
    # even the owner is stopped by the trigger
    with psycopg.connect(OWNER_DSN) as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("UPDATE audit.events SET action='x'")


def test_audit_chain_detects_tampering(seeded):
    from dpdp import worker
    seeded.post("/v1/consent", json=consent_body(seeded, ref="chain_1"))
    v = seeded.get("/v1/audit/verify").json()
    assert v["valid"] and v["events_checked"] > 10
    rep = worker.run_once(checkpoint=True, sender=lambda *a: None)[str(seeded.tenant_id)]
    assert rep["checkpoint"]["to_seq"] == v["events_checked"]
    with psycopg.connect(OWNER_DSN) as c:  # simulate a DBA tampering with triggers disabled
        c.execute("ALTER TABLE audit.events DISABLE TRIGGER audit_append_only")
        c.execute("UPDATE audit.events SET details='{\"tampered\":true}' WHERE tenant_id=%s AND seq=3", (seeded.tenant_id,))
        c.execute("ALTER TABLE audit.events ENABLE TRIGGER audit_append_only")
    v = seeded.get("/v1/audit/verify").json()
    assert v == {**v, "valid": False, "broken_at": 3, "reason": "row_hash_mismatch"}


def test_scopes_enforced(seeded, client):
    k = seeded.post("/v1/admin/api-clients", json={"name": "app", "scopes": ["consent:verify"]}).json()["api_key"]
    h = {"Authorization": f"Bearer {k}"}
    assert client.post("/v1/consent", headers=h, json=consent_body(seeded)).status_code == 403
    assert client.get("/v1/consent/verify", headers=h, params={"principal_ref": "x", "purpose": "marketing_email"}).status_code == 200
    assert client.get("/v1/purposes").status_code == 401


def test_pii_never_stored_in_clear(seeded):
    seeded.post("/v1/consent", json=consent_body(seeded, ref="9876543210"))
    with psycopg.connect(OWNER_DSN) as c:
        dump = json.dumps(c.execute("SELECT row_to_json(p) FROM identity.principals p").fetchall())
        dump += json.dumps(c.execute("SELECT evidence FROM consent.consent_artifacts").fetchall())
    assert "9876543210" not in dump and "203.0.113.24" not in dump


def _cm_post(api, body: dict, secret_hex: str, ts: str | None = None):
    raw = json.dumps(body).encode()
    ts = ts or datetime.now(UTC).isoformat()
    sig = crypto.hmac_signature(bytes.fromhex(secret_hex), ts, raw)
    return api.c.post(f"/v1/integrations/{api.slug}/consent-managers/cm-one/events", content=raw,
                      headers={"X-CM-Signature": sig, "X-CM-Timestamp": ts, "Content-Type": "application/json"})


def test_consent_manager_webhook(seeded):
    api = seeded
    secret = api.post("/v1/admin/subscribers", json={"code": "cm-one", "kind": "consent_manager",
                                                     "webhook_url": "https://cm.example/hook", "topics": ["consent.v1"]}).json()["signing_secret"]
    api.post("/v1/consent", json=consent_body(api, ref="cm_user"))
    ev = {"event_id": "evt_1", "event_type": "consent.withdrawn", "cm_artifact_ref": "cmart_1", "cm_sequence": 5,
          "principal": {"fiduciary_principal_ref": "cm_user"}, "purposes": ["marketing_email"],
          "occurred_at": datetime.now(UTC).isoformat()}
    r = _cm_post(api, ev, secret)
    assert r.status_code == 202 and r.json()["status"] == "applied", r.text
    assert _cm_post(api, ev, secret).json()["status"] == "duplicate"
    assert _cm_post(api, {**ev, "event_id": "evt_0", "cm_sequence": 4}, secret).json()["status"] == "stale"
    assert _cm_post(api, {**ev, "event_id": "evt_2"}, "00" * 32).status_code == 401
    assert _cm_post(api, {**ev, "event_id": "evt_3"}, secret, ts="2020-01-01T00:00:00+00:00").status_code == 401
    unmatched = {**ev, "event_id": "evt_4", "cm_sequence": 9, "cm_artifact_ref": "x", "principal": {"fiduciary_principal_ref": "nope"}}
    assert _cm_post(api, unmatched, secret).json()["status"] == "unmatched_principal"
    assert api.get("/v1/consent/verify", params={"principal_ref": "cm_user", "purpose": "marketing_email"}).json()["reason"] == "withdrawn"
    # the CM is not echoed its own event, but direct changes reach it
    pending = api.get("/v1/admin/deliveries").json()
    cm_events = [d for d in pending if d["subscriber"] == "cm-one"]
    assert all(d["payload"]["data"]["source"] != "consent_manager" for d in cm_events)
    assert len(cm_events) == 3  # the three artifacts from the direct consent
    digest = api.get("/v1/integrations/consent-managers/cm-one/digest").json()
    assert len(digest["principals"]) == 1


def test_webhook_delivery_signed(seeded):
    from dpdp import worker
    api = seeded
    api.post("/v1/admin/subscribers", json={"code": "hooked", "kind": "internal_app",
                                            "webhook_url": "https://app.internal/hook", "topics": ["consent.v1"]})
    api.post("/v1/consent", json=consent_body(api, ref="hook_user"))
    got = []
    worker.run_once(checkpoint=False, sender=lambda url, body, headers: got.append((url, body, headers)))
    mine = [g for g in got if g[0] == "https://app.internal/hook"]
    assert len(mine) == 3 and all("X-DPDP-Signature" in g[2] for g in mine)
    def boom(*a):
        raise RuntimeError("down")
    api.post("/v1/consent/withdraw", json={"principal_ref": "hook_user", "purposes": "all"})
    rep = worker.run_once(checkpoint=False, sender=boom)[str(api.tenant_id)]
    assert rep["failed"] >= 1
    assert api.get("/v1/admin/deliveries", params={"status": "failed"}).json()


def test_discovery_classifiers():
    from dpdp.modules.discovery import classify_column, verhoeff_ok
    assert verhoeff_ok("234123412346")
    f = {x["pii_type"] for x in classify_column("customer_mobile", ["9876543210", "+91 9123456789", "8000000000"])}
    assert "mobile_in" in f
    f = {x["pii_type"] for x in classify_column("notes", ["PAN ABCPE1234F on file", "nothing", "ABCPE1234F"])}
    assert "pan" in f
    assert classify_column("aadhaar_no", ["234123412346"])[0]["pii_type"] == "aadhaar"
    assert not [x for x in classify_column("id", ["234123412345"]) if x["pii_type"] == "aadhaar"]


def test_governance_dashboard_and_export(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="gov_1"))
    d = api.post("/v1/dpias", json={"title": "Recommendations", "template": "new_technology", "purposes": ["personalised_ads"],
                                    "answers": {"technology_description": "ML"},
                                    "risks": [{"risk": "bias", "likelihood": 4, "impact": 4}]}).json()
    assert "novelty" in d["unanswered"]
    assert api.post(f"/v1/dpias/{d['dpia_id']}/decision", json={"decision": "approved"}).json()["title"] == "dpia_incomplete"
    api.post("/v1/algorithms", json={"name": "recs-v2", "inputs": ["order_history"], "owner": "ml-team",
                                     "assessment": {"fairness": "pass", "risk_to_rights": "low"}})
    dash = api.get("/v1/dashboard").json()
    assert dash["consent"]["principals"] >= 1 and dash["notice_locale_coverage"][0]["locales"] == 23
    exp = api.get("/v1/audit/export").json()
    assert exp["bundle"]["audit_chain"]["valid"] and exp["bundle"]["ropa"]
    payload = crypto.canonical_json(exp["bundle"])
    assert crypto.sha256(payload).hex() == exp["sha256"]
    pdf = api.get("/v1/audit/export", params={"fmt": "pdf"})
    assert pdf.content.startswith(b"%PDF-1.4")


def test_key_lookup_does_not_deadlock_a_full_pool(api):
    """Found by the end-to-end load test: with every pooled connection held by a request, each request's key lookup
    waited for one more connection from the same pool and none ever came back."""
    import threading

    from dpdp.core import db
    crypto._ACTIVE_CACHE.clear()
    crypto._DEK_CACHE.clear()
    n = db.pool().max_size
    barrier, done, errors = threading.Barrier(n), [], []

    def request():
        try:
            with db.tx(api.tenant_id, "t") as cur:
                cur.execute("SELECT 1")
                barrier.wait(timeout=10)  # every connection of the main pool is now held
                crypto.encrypt(api.tenant_id, b"x")
            done.append(1)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=request) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert not errors and len(done) == n
