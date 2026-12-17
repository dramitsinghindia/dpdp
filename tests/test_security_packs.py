"""CERT-In Directions 2022 and protected systems (IT Act s.70, Protected System Rules 2018)."""
from datetime import UTC, datetime, timedelta

import psycopg
from conftest import OWNER_DSN

from dpdp import regimes


def _enable(api, *codes):
    r = api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": list(codes)})
    assert r.status_code == 200, r.text
    return r.json()


def test_security_packs_are_not_privacy_laws(api):
    assert len(regimes.get("cert_in")["incident_categories"]) == 20
    assert regimes.primary(["cert_in", "gdpr"]) == "gdpr"
    assert api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": ["cert_in"]}).json()["title"] == "privacy_law_required"
    assert _enable(api, "cert_in", "dpdp")["default"] == "dpdp"


def test_cert_in_six_hour_duty_and_report(seeded):
    api = seeded
    _enable(api, "dpdp", "cert_in")
    api.post("/v1/security/contacts", json={"role": "cert_in_poc", "name": "R. Iyer", "designation": "CISO",
                                            "email": "soc@acme.example", "phone": "+91 22 4000 0000"})
    noticed = datetime.now(UTC) - timedelta(hours=1)
    bad = api.post("/v1/breaches", json={"title": "x", "detected_at": noticed.isoformat(), "aware_at": noticed.isoformat(),
                                         "nature": "unauthorised_access", "data_categories": [], "cyber_category": "made up"})
    assert bad.json()["title"] == "unknown_cyber_category"
    inc = api.post("/v1/breaches", json={"title": "Ransomware on file server", "detected_at": noticed.isoformat(),
                                         "aware_at": noticed.isoformat(), "nature": "unavailability",
                                         "data_categories": ["contact"], "cyber_category": regimes.get("cert_in")["incident_categories"][4]}).json()
    duty = next(o for o in inc["obligations"] if o["regime"] == "cert_in")
    assert duty["recipient"] == "cert_in" and datetime.fromisoformat(duty["due_at"]) == noticed + timedelta(hours=6)
    assert not any(o["regime"] == "it_act_70" for o in inc["obligations"])
    facts = api.get(f"/v1/breaches/{inc['incident_id']}/cert-in-report").json()
    assert facts["point_of_contact"]["name"] == "R. Iyer" and facts["incident_type"].startswith("Malicious code")
    assert datetime.fromisoformat(facts["report_due_at"]) == noticed + timedelta(hours=6)
    from dpdp import worker
    worker.run_timers(api.tenant_id, datetime.now(UTC) + timedelta(hours=6))
    with psycopg.connect(OWNER_DSN) as c:
        entries = [r[0] for r in c.execute("SELECT entry FROM breach.timeline WHERE incident_id=%s", (inc["incident_id"],))]
    assert any("(cert_in): deadline reached" in e for e in entries)


def test_log_retention_floor(seeded):
    from dpdp.core import db, housekeeping
    api = seeded
    _enable(api, "dpdp", "cert_in")
    with psycopg.connect(OWNER_DSN) as c:
        sub = c.execute("SELECT subscriber_id FROM core.subscribers WHERE tenant_id=%s LIMIT 1", (api.tenant_id,)).fetchone()[0]
        ev = c.execute("""INSERT INTO core.outbox (tenant_id, topic, event_type, aggregate_key, payload, published_at, created_at)
                          VALUES (%s,'consent.v1','t','k','{}', now() - interval '100 days', now() - interval '100 days')
                          RETURNING event_id""", (api.tenant_id,)).fetchone()[0]
        c.execute("""INSERT INTO core.deliveries (tenant_id, subscriber_id, event_id, status, delivered_at)
                     VALUES (%s,%s,%s,'delivered', now() - interval '100 days')""", (api.tenant_id, sub, ev))
    with db.tx(api.tenant_id, "test") as cur:
        assert "deliveries" not in housekeeping.run(cur, api.tenant_id, datetime.now(UTC))   # kept: under 180 days
    with db.tx(api.tenant_id, "test") as cur:
        assert housekeeping.run(cur, api.tenant_id, datetime.now(UTC) + timedelta(days=81))["deliveries"] == 1


def test_protected_system_register_and_controls(seeded):
    api = seeded
    _enable(api, "dpdp", "it_act_70")
    c = api.get("/v1/security/compliance").json()
    pack = c["packs"][0]
    assert pack["regime"] == "it_act_70" and pack["gaps"] >= 5
    assert {r["role"] for r in pack["contacts"]} == {"issc_chair", "it_head", "ciso", "financial_advisor", "nciipc_rep"}
    s = api.post("/v1/security/protected-systems", json={"code": "core-banking", "name": "Core banking",
                                                         "notification_ref": "S.O. 1234(E) dated 01.01.2026", "sector": "BFSI"})
    assert s.status_code == 201, s.text
    g1 = api.post("/v1/security/protected-systems/core-banking/personnel",
                  json={"person": "A. Rao", "role": "DBA", "access_level": "administrator"}).json()
    g2 = api.post("/v1/security/protected-systems/core-banking/personnel",
                  json={"person": "B. Shah", "role": "Vendor engineer", "access_level": "remote support"}).json()
    assert api.post("/v1/security/protected-systems/core-banking/personnel-review",
                    json={"keep": [g1["grant_id"]], "summary": "Annual review"}).json()["title"] == "review_incomplete"
    r = api.post("/v1/security/protected-systems/core-banking/personnel-review",
                 json={"keep": [g1["grant_id"]], "revoke": [g2["grant_id"]], "summary": "Annual review 2026"}).json()
    assert r == {"kept": 1, "revoked": 1}
    assert [p["person"] for p in api.get("/v1/security/protected-systems/core-banking/personnel").json()] == ["A. Rao"]
    two_years_ago = (datetime.now(UTC) - timedelta(days=740)).isoformat()
    assert api.post("/v1/security/activities", json={"activity": "validation_assessment", "system_code": "core-banking",
                                                     "performed_at": two_years_ago, "summary": "Validation by empanelled auditor",
                                                     "evidence_sha256": "a" * 64}).status_code == 201
    assert api.post("/v1/security/activities", json={"activity": "made_up", "performed_at": two_years_ago,
                                                     "summary": "xxxxx"}).json()["title"] == "unknown_activity"
    for role in ("issc_chair", "it_head", "ciso", "financial_advisor", "nciipc_rep"):
        api.post("/v1/security/contacts", json={"role": role, "name": f"Person {role}"})
    ctl = {(x["id"], x["system"]): x for x in api.get("/v1/security/compliance").json()["packs"][0]["controls"]}
    assert ctl[("personnel", "core-banking")]["status"] == "ok"
    assert ctl[("validation", "core-banking")]["status"] == "overdue"        # every two years, rule 3(2)(f)
    assert ctl[("vtr", "core-banking")]["status"] == "missing"
    # evidence is append-only
    with psycopg.connect(OWNER_DSN) as c:
        try:
            c.execute("UPDATE security.activities SET summary='x' WHERE tenant_id=%s", (api.tenant_id,))
            raise AssertionError("update should fail")
        except psycopg.Error:
            c.rollback()
    # an incident on the protected system adds the NCIIPC duty
    t = datetime.now(UTC).isoformat()
    inc = api.post("/v1/breaches", json={"title": "Suspicious admin login", "detected_at": t, "aware_at": t,
                                         "nature": "unauthorised_access", "data_categories": [],
                                         "protected_systems": ["core-banking"]}).json()
    assert any(o["regime"] == "it_act_70" and o["recipient"] == "nciipc" for o in inc["obligations"])
    assert api.post("/v1/breaches", json={"title": "x", "detected_at": t, "aware_at": t, "nature": "loss",
                                          "data_categories": [], "protected_systems": ["nope"]}).json()["title"] == \
        "protected_system_not_found"


def test_ntp_check_records_evidence(api, monkeypatch):
    from dpdp.core import db
    from dpdp.modules import security
    _enable(api, "dpdp", "cert_in")
    monkeypatch.setattr(security, "sntp_offset", lambda h, timeout=2.0: 0.012 if h != "down.example" else (_ for _ in ()).throw(OSError()))
    with db.tx(api.tenant_id, "test") as cur:
        r = security.ntp_check(cur, api.tenant_id, ["samay1.nic.in", "down.example"])
    assert r["outcome"] == "ok" and r["details"]["servers"]["down.example"].startswith("unreachable")
    ctl = {x["id"]: x for x in api.get("/v1/security/compliance").json()["packs"][0]["controls"]}
    assert ctl["ntp_sync"]["status"] == "ok"
