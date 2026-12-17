import json
from datetime import UTC, datetime, timedelta

import psycopg
from conftest import OWNER_DSN, consent_body


def test_api_key_lifecycle(api):
    r = api.post("/v1/admin/api-clients", json={"name": "svc", "scopes": ["consent:verify"], "expires_in_days": 30}).json()
    h = {"Authorization": f"Bearer {r['api_key']}"}
    assert api.c.get("/v1/purposes", headers=h).status_code == 200
    keys = {k["name"]: k for k in api.get("/v1/admin/api-clients").json()}
    assert keys["svc"]["state"] == "expiring" and keys["svc"]["last_used_at"]
    rot = api.post(f"/v1/admin/api-clients/{r['client_id']}/rotate", json={"grace_hours": 0})
    assert rot.status_code == 201, rot.text
    h2 = {"Authorization": f"Bearer {rot.json()['api_key']}"}
    assert api.c.get("/v1/purposes", headers=h).status_code == 401      # old key: grace 0
    assert api.c.get("/v1/purposes", headers=h2).status_code == 200
    assert api.post(f"/v1/admin/api-clients/{rot.json()['client_id']}/revoke").status_code == 200
    assert api.c.get("/v1/purposes", headers=h2).status_code == 401
    # the tenant's only admin key cannot revoke itself
    me = next(k for k in api.get("/v1/admin/api-clients").json() if k["name"] == "bootstrap-admin")
    assert api.post(f"/v1/admin/api-clients/{me['client_id']}/revoke").json()["title"] == "last_admin_key"


def test_housekeeping_keeps_evidence(seeded):
    from dpdp.core import db, housekeeping
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="hk_1", contact={"email": "hk@example.com"}))
    api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": "hk@example.com"})
    with psycopg.connect(OWNER_DSN) as c:
        before = c.execute("SELECT count(*) FROM audit.events WHERE tenant_id=%s", (api.tenant_id,)).fetchone()[0]
    with db.tx(api.tenant_id, "test") as cur:
        out = housekeeping.run(cur, api.tenant_id, datetime.now(UTC) + timedelta(days=2))
    assert out.get("otp_challenges") == 1
    with psycopg.connect(OWNER_DSN) as c:
        assert c.execute("SELECT count(*) FROM audit.events WHERE tenant_id=%s", (api.tenant_id,)).fetchone()[0] == before
        assert c.execute("SELECT count(*) FROM consent.consent_artifacts WHERE tenant_id=%s",
                         (api.tenant_id,)).fetchone()[0] > 0


def test_request_id_and_metrics(client, monkeypatch):
    r = client.get("/healthz", headers={"X-Request-ID": "abc12345-trace"})
    assert r.headers["x-request-id"] == "abc12345-trace"
    assert len(client.get("/healthz", headers={"X-Request-ID": "bad id\n"}).headers["x-request-id"]) == 32
    m = client.get("/metrics").text
    assert 'dpdp_http_requests_total{method="GET",route="/healthz",status="200"}' in m
    monkeypatch.setenv("DPDP_METRICS_TOKEN", "scrape-secret")
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer scrape-secret"}).status_code == 200


def test_erasure_replay_after_platform_restore(seeded, tmp_path):
    import replay_erasures
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="gone_1"))
    api.post("/v1/rights/requests", json={"principal_ref": "gone_1", "type": "erasure"})
    cid = api.get("/v1/audit/events", params={"action": "erasure.cascade.create"}).json()[-1]["resource"].split(":")[1]
    for t in api.get(f"/v1/erasure/cascade/{cid}").json()["plan"]:
        if t["status"] == "sent":
            api.post("/v1/erasure/receipts", json={"task_id": t["task_id"], "result": "erased",
                                                   "completed_at": datetime.now(UTC).isoformat()})
    journal = api.get("/v1/erasure/journal").json()
    assert journal and api.get("/v1/erasure/journal", params={"system": "crm-db"}).json()
    f = tmp_path / "journal.ndjson"
    f.write_text("\n".join(json.dumps(e, default=str) for e in journal))
    token = journal[0]["principal_token"]
    with psycopg.connect(OWNER_DSN) as c:  # simulate a restore from before the erasure
        c.execute("UPDATE identity.principals SET erased_at=NULL, ref_ciphertext='\\x01' WHERE principal_token=%s", (token,))
    out = replay_erasures.replay_platform(OWNER_DSN, api.slug, [str(f)])
    assert out["re_shredded"] == 1
    with psycopg.connect(OWNER_DSN) as c:
        row = c.execute("SELECT erased_at, ref_ciphertext FROM identity.principals WHERE principal_token=%s",
                        (token,)).fetchone()
    assert row[0] is not None and bytes(row[1]) == b"\x00"
    assert replay_erasures.replay_platform(OWNER_DSN, api.slug, [str(f)])["re_shredded"] == 0
