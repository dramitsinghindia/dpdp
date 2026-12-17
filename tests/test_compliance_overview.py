"""The compliance overview: a score per enabled law, overdue and upcoming items, and the six-month request trend."""
from datetime import UTC, datetime, timedelta

import psycopg
from conftest import OWNER_DSN, consent_body


def test_overview_scores_each_law(seeded):
    api = seeded
    assert api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": ["dpdp", "gdpr", "it_act_70"]}).status_code == 200
    o = api.get("/v1/compliance/overview")
    assert o.status_code == 200, o.text
    o = o.json()
    by = {law["regime"]: law for law in o["laws"]}
    assert set(by) == {"dpdp", "gdpr", "it_act_70"}
    dpdp = {c["id"]: c for c in by["dpdp"]["checks"]}
    assert dpdp["notice_published"]["ok"] and dpdp["dpo_published"]["ok"]
    assert not dpdp["retention_policies"]["ok"]                     # the seeded tenant has none yet
    assert by["it_act_70"]["kind"] == "security" and by["it_act_70"]["score"] < 100
    assert all(not c["ok"] for c in by["it_act_70"]["failing"])
    assert len(o["requests_trend"]) == 6 and o["requests_trend"][-1]["month"] == datetime.now(UTC).strftime("%Y-%m")
    assert 0 <= o["overall"] <= 100


def test_overview_lists_overdue_and_upcoming(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="cust_9"))
    r = api.post("/v1/rights/requests", json={"type": "access", "principal_ref": "cust_9"})
    assert r.status_code == 201, r.text
    rid = r.json()["request_id"]
    o = api.get("/v1/compliance/overview").json()
    with psycopg.connect(OWNER_DSN) as c:
        c.execute("UPDATE rights.requests SET due_at=now() - interval '1 day' WHERE request_id=%s", (rid,))
    o = api.get("/v1/compliance/overview").json()
    assert any(u["link"] == f"/console/requests/{rid}" for u in o["overdue"])
    dpdp = next(law for law in o["laws"] if law["regime"] == "dpdp")
    assert any(c["id"] == "requests_on_time" for c in dpdp["failing"])
    with psycopg.connect(OWNER_DSN) as c:
        c.execute("UPDATE rights.requests SET due_at=now() + interval '3 days' WHERE request_id=%s", (rid,))
    o = api.get("/v1/compliance/overview").json()
    soon = next(u for u in o["upcoming"] if u["link"].endswith(rid))
    assert not soon["overdue"] and datetime.fromisoformat(soon["due_at"]) < datetime.now(UTC) + timedelta(days=14)


def test_overview_needs_a_governance_scope(seeded, client):
    assert client.get("/v1/compliance/overview").status_code == 401


def test_metrics_carry_compliance_gauges_without_personal_data(seeded, client):
    from dpdp.core import compliance_metrics
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="metrics_1", contact={"email": "metrics_1@mail.example"}))
    api.post("/v1/rights/requests", json={"type": "access", "principal_ref": "metrics_1"})
    compliance_metrics.reset_cache()
    body = client.get("/metrics").text
    assert f'dpdp_compliance_score{{tenant="{api.slug}",regime="dpdp",kind="privacy"}}' in body
    assert f'dpdp_rights_requests_open{{tenant="{api.slug}",regime="dpdp"}} 1' in body
    assert f'dpdp_consent_events_total{{tenant="{api.slug}",status="granted"}}' in body
    assert f'dpdp_audit_chain_valid{{tenant="{api.slug}"}} 1' in body
    assert "dpdp_compliance_metrics_errors 0" in body
    assert "metrics_1" not in body and "mail.example" not in body
