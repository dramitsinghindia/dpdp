import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
from conftest import OWNER_DSN, consent_body

ROOT = Path(__file__).resolve().parents[1]


def _dpo(api):
    k = api.post("/v1/admin/api-clients", json={"name": "dpo", "scopes": ["breach:approve", "breach:admin",
                                                                         "governance:approve"]}).json()["api_key"]
    return {"Authorization": f"Bearer {k}"}


def _intimate(api, iid, h, recipient, facts):
    d = api.post(f"/v1/breaches/{iid}/intimations", json={"recipient": recipient, "facts": facts}).json()
    assert d["ready_for_approval"], d["missing_fields"]
    assert api.c.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/approve", headers=h).status_code == 200
    return api.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/send").json()


def test_breach_drill_passes_gate_and_sends_nothing(seeded):
    api = seeded
    h = _dpo(api)
    api.post("/v1/consent", json=consent_body(api, ref="drill_1", contact={"email": "d1@example.com"}))
    aware = datetime.now(UTC) - timedelta(hours=2)
    inc = api.post("/v1/breaches", json={
        "title": "Go-live drill: leaked CRM export", "detected_at": aware.isoformat(), "aware_at": aware.isoformat(),
        "nature": "unauthorised_disclosure", "data_categories": ["contact"], "is_drill": True}).json()
    assert inc["reference_no"].startswith("DRILL-") and inc["is_drill"]
    iid = inc["incident_id"]
    api.post(f"/v1/breaches/{iid}/affected", json={"principal_refs": ["drill_1"], "data_categories": ["contact"]})
    sent = _intimate(api, iid, h, "principals", {"description": "Drill", "consequences": "None", "mitigation": "None",
                                                 "safety_steps": "None"})
    assert sent["principal_notices"] == 1
    _intimate(api, iid, h, "board_initial", {"description": "Drill", "likely_impact": "None", "location": "Pune DC"})
    _intimate(api, iid, h, "board_detailed", {
        "facts": "f", "circumstances": "c", "reasons": "r", "mitigation_measures": "m",
        "findings_on_person_responsible": "n/a", "remedial_measures": "rm", "principal_intimation_report": "done"})
    rep = api.get(f"/v1/breaches/{iid}/drill-report").json()
    assert rep["passed"] and rep["checks"]["detailed_report_within_window"] and rep["signature"]
    # nothing was queued for the principal, nothing was emitted to subscribers, and the dashboard ignores drills
    with psycopg.connect(OWNER_DSN) as c:
        assert c.execute("SELECT count(*) FROM notify.messages WHERE ref_id=%s", (iid,)).fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM core.outbox WHERE tenant_id=%s AND topic = 'breach.v1'",
                         (api.tenant_id,)).fetchone()[0] == 0
    assert api.get("/v1/dashboard").json()["open_breaches"] == []


def test_breach_close_rules(seeded):
    api = seeded
    now = datetime.now(UTC).isoformat()
    iid = api.post("/v1/breaches", json={"title": "Suspicious login", "detected_at": now, "aware_at": now,
                                         "nature": "unauthorised_access", "data_categories": ["contact"]}).json()["incident_id"]
    r = api.patch(f"/v1/breaches/{iid}", json={"status": "closed"})
    assert r.status_code == 409 and r.json()["title"] == "detailed_report_pending"
    r = api.patch(f"/v1/breaches/{iid}", json={"status": "closed",
                                               "dismissed_reason": "Forensics showed no personal data was accessed."})
    assert r.status_code == 200, r.text
    assert api.get(f"/v1/breaches/{iid}").json()["dismissed_reason"].startswith("Forensics")


def test_offline_audit_export_verifier(seeded, tmp_path):
    from dpdp import worker
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="aud_1"))
    worker.run_once(checkpoint=True, sender=lambda *a: None)
    api.post("/v1/consent", json=consent_body(api, ref="aud_2"))
    worker.run_once(checkpoint=True, sender=lambda *a: None)
    doc = api.get("/v1/audit/export", params={"include_events": "true"}).json()
    assert len(doc["bundle"]["audit_checkpoints"]) >= 2
    f = tmp_path / "bundle.json"
    f.write_text(json.dumps(doc))
    key = tmp_path / "key.pem"
    key.write_text(doc["public_key_pem"])
    script = str(ROOT / "scripts" / "verify_audit_export.py")
    ok = subprocess.run([sys.executable, script, str(f), "--pubkey", str(key)], capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert json.loads(ok.stdout)["checks"] == {"bundle_signature": True, "bundle_sha256": True, "chain": True,
                                                "checkpoints": True}
    # tamper with one event: the chain breaks (and the bundle signature no longer matches)
    doc["bundle"]["audit_events"][1]["actor_id"] = "someone-else"
    f.write_text(json.dumps(doc))
    bad = subprocess.run([sys.executable, script, str(f), "--pubkey", str(key)], capture_output=True, text=True)
    out = json.loads(bad.stdout)
    assert bad.returncode == 1 and not out["checks"]["chain"] and not out["checks"]["bundle_signature"]


def test_free_text_detection_and_redaction(seeded):
    api = seeded
    text = ("Smt. Lakshmi Narayanan (9876543210) was diagnosed with diabetes. Ship to Flat 12B, Green Park, MG Road, "
            "Bengaluru 560001. Refund to A/c no 123456789012.")
    r = api.post("/v1/inventory/classify-text", json={"text": text}).json()
    assert {"person_name", "mobile_in", "health_info", "postal_address", "bank_account"} <= set(r["types"])
    assert "Lakshmi" not in r["redacted"] and "9876543210" not in r["redacted"] and "560001" not in r["redacted"]
    clean = api.post("/v1/inventory/classify-text", json={"text": "Order 1234567 was late; the store apologised."}).json()
    assert clean["types"] == []
    col = api.post("/v1/inventory/classify", json={"column": "ticket_notes", "samples": [text] * 4}).json()
    assert {"person_name", "health_info"} <= {f["pii_type"] for f in col["findings"]}
    assert api.post("/v1/inventory/classify", json={"column": "panel_count", "samples": ["3", "4"]}).json()["findings"] == []


def test_fairness_harness(seeded):
    api = seeded
    api.post("/v1/algorithms", json={"name": "credit-limit-v3", "inputs": ["income", "repayment_history"], "owner": "risk"})
    fair = {"dataset_ref": "holdout-2027Q1", "protected_attribute": "gender", "groups": {
        "female": {"n": 500, "predicted_positive": 240, "actual_positive": 260, "true_positive": 220, "false_positive": 20},
        "male": {"n": 500, "predicted_positive": 250, "actual_positive": 270, "true_positive": 228, "false_positive": 22}}}
    r = api.post("/v1/algorithms/credit-limit-v3/fairness-tests", json=fair)
    assert r.status_code == 201, r.text
    assert r.json()["passed"] and r.json()["metrics"]["summary"]["disparate_impact_ratio"] == 0.96
    biased = {**fair, "protected_attribute": "age_band", "groups": {
        "under_25": {"n": 200, "predicted_positive": 40}, "25_plus": {"n": 800, "predicted_positive": 400}}}
    b = api.post("/v1/algorithms/credit-limit-v3/fairness-tests", json=biased).json()
    assert not b["passed"] and not b["metrics"]["checks"]["disparate_impact"]
    algos = api.get("/v1/algorithms").json()
    assert algos[0]["assessment"]["fairness"]["gender"]["passed"] is True
    assert algos[0]["last_fairness_test"]["passed"] is False
    assert len(api.get("/v1/algorithms/credit-limit-v3/fairness-tests").json()) == 2
    bad = api.post("/v1/algorithms/credit-limit-v3/fairness-tests", json={**fair, "groups": {
        "a": {"n": 5, "predicted_positive": 9}, "b": {"n": 5, "predicted_positive": 1}}})
    assert bad.status_code == 422
    with psycopg.connect(OWNER_DSN) as c:  # results are append-only
        try:
            c.execute("UPDATE governance.fairness_tests SET passed = true")
            raise AssertionError("update allowed")
        except psycopg.Error:
            pass


def test_fairness_cli_aggregates_locally(tmp_path):
    f = tmp_path / "p.csv"
    f.write_text("gender,approved,repaid\nf,1,1\nf,0,1\nm,1,0\nm,1,1\n")
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "fairness_check.py"), str(f), "--algorithm", "x",
                          "--attribute", "gender", "--group-col", "gender", "--pred-col", "approved",
                          "--label-col", "repaid", "--dataset", "t", "--dry-run"], capture_output=True, text=True)
    body = json.loads(out.stdout)
    assert body["groups"]["f"] == {"n": 2, "predicted_positive": 1, "actual_positive": 2, "true_positive": 1,
                                   "false_positive": 0}
    assert body["groups"]["m"]["false_positive"] == 1


def test_sdf_annual_cycle(seeded):
    from dpdp import worker
    api = seeded
    assert api.post("/v1/sdf/audit-cycles", json={"period_start": "2027-01-01"}).status_code == 409  # not an SDF yet
    with psycopg.connect(OWNER_DSN) as c:
        c.execute("UPDATE core.tenants SET is_sdf=true WHERE tenant_id=%s", (api.tenant_id,))
    worker.run_once(checkpoint=False, sender=lambda *a: None)  # the worker opens the current cycle by itself
    cycles = api.get("/v1/sdf/audit-cycles").json()
    assert len(cycles) == 1 and cycles[0]["status"] == "open"
    cid = cycles[0]["cycle_id"]
    prep = api.post(f"/v1/sdf/audit-cycles/{cid}/prepare").json()
    assert prep["status"] == "evidence_ready" and prep["evidence"]["sha256"]
    assert "breaches_in_period" not in prep["dpia"]["unanswered"]
    h = _dpo(api)
    done = api.c.post(f"/v1/sdf/audit-cycles/{cid}/complete", headers=h,
                      json={"auditor": "Independent Auditors LLP", "report_ref": "IA/2027/14"})
    assert done.status_code == 409 and done.json()["title"] == "dpia_not_approved"
    answers = {q: "answered" for q in ("processing_overview", "risk_register_review", "audit_findings", "mitigations")}
    with psycopg.connect(OWNER_DSN) as c:
        c.execute("UPDATE governance.dpias SET answers = answers || %s::jsonb WHERE dpia_id=%s",
                  (json.dumps(answers), prep["dpia"]["dpia_id"]))
    assert api.c.post(f"/v1/dpias/{prep['dpia']['dpia_id']}/decision", headers=h,
                      json={"decision": "approved"}).status_code == 200
    done = api.c.post(f"/v1/sdf/audit-cycles/{cid}/complete", headers=h,
                      json={"auditor": "Independent Auditors LLP", "report_ref": "IA/2027/14"}).json()
    assert done["status"] == "completed" and done["next_cycle"]["status"] == "open"
    # reminders fire for the open cycle as its due date passes
    worker.run_once(datetime.now(UTC) + timedelta(days=800), checkpoint=False, sender=lambda *a: None)
    assert api.get("/v1/audit/events", params={"action": "sdf.cycle.reminder"}).json()


def test_platform_operator_and_tenant_isolation(client, monkeypatch, api):
    token = "op-test-token-123"
    monkeypatch.setenv("DPDP_OPERATOR_TOKEN_SHA256", hashlib.sha256(token.encode()).hexdigest())
    op = {"Authorization": f"Bearer {token}"}
    assert client.get("/v1/platform/tenants", headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = client.post("/v1/platform/tenants", headers=op, json={
        "slug": "saas-co", "legal_name": "SaaS Co Pvt Ltd", "dpo": {"name": "D", "email": "dpo@saas.example"},
        "rate_limit_per_min": 3, "max_principals": 1})
    assert r.status_code == 201, r.text
    key, tid = r.json()["admin_api_key"], r.json()["tenant_id"]
    h = {"Authorization": f"Bearer {key}"}
    assert client.post("/v1/platform/tenants", headers=op, json={
        "slug": "saas-co", "legal_name": "Dup", "dpo": {"name": "D", "email": "d@x.example"}}).status_code == 409
    # rate limit: 3 requests a minute
    codes = [client.get("/v1/purposes", headers=h).status_code for _ in range(4)]
    assert codes[:3] == [200, 200, 200] and codes[3] == 429
    client.patch(f"/v1/platform/tenants/{tid}", headers=op, json={"rate_limit_per_min": 1000})
    from dpdp.core import auth
    auth._windows.clear()
    # quota: one Data Principal
    pr = client.post("/v1/purposes", headers=h, json={"code": "p_main", "title": "P", "data_categories": ["contact"]})
    assert pr.status_code == 201, pr.text
    from dpdp.config import REQUIRED_NOTICE_LOCALES
    item = {"title": "t", "description": "d", "data_items": ["x"], "services_enabled": "s",
            "withdraw_url": "https://x.example/w", "rights_url": "https://x.example/r"}
    client.post("/v1/notices", headers=h, json={"notice_code": "n_main", "items": [
        {"purpose": "p_main", "locale": loc, "body": item} for loc in REQUIRED_NOTICE_LOCALES]})
    pub = client.post("/v1/notices/n_main/versions/1/publish", headers=h, json={})
    assert pub.status_code == 200, pub.text
    ch = pub.json()["content_hash"]

    def consent(ref):
        return client.post("/v1/consent", headers=h, json={
            "principal_ref": ref, "notice": {"code": "n_main", "version": 1, "content_hash": ch},
            "occurred_at": datetime.now(UTC).isoformat(), "decisions": [{"purpose": "p_main", "status": "granted"}]})
    assert consent("u1").status_code == 201
    assert consent("u2").status_code == 429
    # suspension blocks the tenant's keys and its portal
    assert client.patch(f"/v1/platform/tenants/{tid}", headers=op, json={"status": "suspended"}).status_code == 422
    assert client.patch(f"/v1/platform/tenants/{tid}", headers=op,
                        json={"status": "suspended", "reason": "unpaid invoices"}).json()["status"] == "suspended"
    assert client.get("/v1/purposes", headers=h).status_code == 401
    assert client.post("/v1/portal/saas-co/login/start", json={"identifier": "a@b.example"}).status_code == 404
    from dpdp.worker import tenants
    assert tid not in [str(t) for t in tenants()]
    client.patch(f"/v1/platform/tenants/{tid}", headers=op, json={"status": "active"})
    assert client.get("/v1/purposes", headers=h).status_code == 200
    listed = client.get("/v1/platform/tenants", headers=op).json()
    assert "hmac_key" not in listed[0]
    # the application role can only see its own tenant row
    from dpdp.core import db
    with db.tx(api.tenant_id) as cur:
        assert [r["tenant_id"] for r in cur.execute("SELECT tenant_id FROM core.tenants")] == [api.tenant_id]
        try:
            cur.execute("UPDATE core.tenants SET is_sdf=true")
            raise AssertionError("app role could change tenant flags")
        except psycopg.Error:
            pass


def test_otp_start_never_reveals_accounts(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="otp_known", contact={"email": "known@example.com"}))
    known = [api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": "known@example.com"}) for _ in range(7)]
    unknown = api.c.post(f"/v1/portal/{api.slug}/login/start", json={"identifier": "nobody@example.com"})
    assert {r.status_code for r in known} == {200} and unknown.status_code == 200
    assert set(known[-1].json()) == set(unknown.json())  # same shape, even past the hourly limit


def test_demo_seed_runs_clean(client):
    """The demo seed exercises most write APIs end to end."""
    import seed_demo
    from conftest import _tenant
    _, key = _tenant("demoseed")
    out = seed_demo.seed(seed_demo.Client("", key, http=client), customers=35)
    assert out["customers"] == 35 and out["notice_locales"] == 23
    h = {"Authorization": f"Bearer {key}"}
    dash = client.get("/v1/dashboard", headers=h).json()
    assert dash["consent"]["principals"] >= 33
    assert len(client.get("/v1/rights/requests", headers=h).json()) >= 4


def test_demo_seed_all_laws(client):
    """--all-laws adds data for every pack, and the compliance overview has something to say about each."""
    import seed_demo
    from conftest import _tenant
    _, key = _tenant("demoall")
    api = seed_demo.Client("", key, http=client)
    out = seed_demo.seed_all_laws(api, seed_demo.seed(api, customers=35))
    assert {"cert_in", "it_act_70", "gdpr", "dpdp"} <= set(out["obligations"])
    o = api.get("/v1/compliance/overview")
    assert {law["regime"] for law in o["laws"]} == {"dpdp", "gdpr", "ccpa", "cert_in", "it_act_70"}
    s70 = next(law for law in o["laws"] if law["regime"] == "it_act_70")
    assert any(c["id"] == "role_financial_advisor" for c in s70["failing"])
    assert api.get("/v1/privacy/opt-outs", principal_ref="cust_1023")["opted_out"][0]["source"] == "gpc"
    assert any(u["kind"] == "breach_duty" for u in o["upcoming"] + o["overdue"])
