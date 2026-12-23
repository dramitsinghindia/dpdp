from datetime import UTC, datetime, timedelta

import psycopg
from conftest import OWNER_DSN, consent_body


def _age_principal(tenant_id, days: int):
    with psycopg.connect(OWNER_DSN) as c:
        c.execute("UPDATE identity.principals SET last_activity_at = now() - make_interval(days => %s) WHERE tenant_id=%s",
                  (days, tenant_id))


def test_dsar_erasure_with_statutory_override_and_processor(seeded):
    api = seeded
    api.post("/v1/retention-policies", json={
        "code": "gst-invoices", "data_categories": ["invoices"], "basis": "statutory", "duration": "P6Y",
        "action": "erase", "statutory_overrides": [{"law": "CGST Act s.36", "categories": ["invoices"], "retain": "P6Y"}]})
    api.post("/v1/consent", json=consent_body(api, ref="cust_e"))
    r = api.post("/v1/rights/requests", json={"principal_ref": "cust_e", "type": "erasure"})
    assert r.status_code == 201, r.text
    ref = r.json()["reference_no"]
    cascades = api.get("/v1/audit/events", params={"action": "erasure.cascade.create"}).json()
    cid = cascades[-1]["resource"].split(":")[1]
    plan = api.get(f"/v1/erasure/cascade/{cid}").json()
    targets = {t["target"]: t for t in plan["plan"]}
    assert targets["system:billing"]["status"] == "excepted"
    assert targets["system:billing"]["exception"]["type"] == "statutory_retention"
    assert targets["system:crm-db"]["status"] == "sent"
    assert targets["processor:mailer-co"]["status"] == "sent"
    # consents were withdrawn as part of erasure
    assert api.get("/v1/consent/verify", params={"principal_ref": "cust_e", "purpose": "marketing_email"}).json()["decision"] == "deny"
    for t in plan["plan"]:
        if t["status"] == "sent":
            ok = api.post("/v1/erasure/receipts", json={"task_id": t["task_id"], "result": "erased", "records_affected": 1,
                                                       "completed_at": datetime.now(UTC).isoformat()})
            assert ok.status_code == 200, ok.text
    final = api.get(f"/v1/erasure/cascade/{cid}").json()
    assert final["status"] == "partially_completed"
    req = api.get("/v1/rights/requests").json()
    assert [x for x in req if x["reference_no"] == ref][0]["status"] == "partially_fulfilled"
    assert len(api.get("/v1/erasure/journal").json()) == 2


def test_legal_hold_blocks_then_resumes(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="cust_h"))
    hold = api.post("/v1/legal-holds", json={"reference": "LH-42", "reason": "civil suit", "principal_ref": "cust_h"}).json()
    r = api.post("/v1/erasure/cascade", json={"principal_ref": "cust_h", "scope": {"purposes": ["marketing_email"],
                                                                                   "include_processors": False}})
    assert r.status_code == 202, r.text
    c = r.json()
    assert c["status"] == "on_hold" and c["legal_holds"][0]["ref"] == "LH-42"
    rel = api.post(f"/v1/legal-holds/{hold['hold_id']}/release").json()
    assert rel["resumed_cascades"] == [c["cascade_id"]]
    after = api.get(f"/v1/erasure/cascade/{c['cascade_id']}").json()
    assert after["status"] == "running" and after["plan"][0]["status"] == "sent"


def test_dry_run_persists_nothing(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="cust_d"))
    r = api.post("/v1/erasure/cascade", json={"principal_ref": "cust_d", "dry_run": True}).json()
    assert r["status"] == "dry_run" and r["plan"]
    assert api.c.get(f"/v1/erasure/cascade/{r['cascade_id']}", headers=api.h).status_code == 404


def test_inactivity_48h_notice_then_erase_or_cancel(seeded):
    from dpdp import worker
    api = seeded
    r = api.post("/v1/retention-policies", json={"code": "mkt-inactive", "purpose": "marketing_email",
                                                  "data_categories": ["contact"], "basis": "inactivity", "duration": "P3Y",
                                                  "pre_erasure_notice": "PT24H"})
    assert r.json()["title"] == "notice_too_short"
    api.post("/v1/retention-policies", json={"code": "mkt-inactive", "purpose": "marketing_email",
                                              "data_categories": ["contact"], "basis": "inactivity", "duration": "P3Y"})
    api.post("/v1/consent", json=consent_body(api, ref="sleepy"))
    api.post("/v1/consent", json=consent_body(api, ref="returns"))
    _age_principal(api.tenant_id, 3 * 365 + 5)
    now = datetime.now(UTC)
    rep = worker.run_once(now, checkpoint=False, sender=lambda *a: None)[str(api.tenant_id)]
    assert rep["inactivity_notices"] == 2
    msgs = api.get("/v1/audit/events", params={"action": "erasure.pre_notice.sent"}).json()
    assert len(msgs) == 2
    # "returns" logs in during the 48 hours
    act = api.post("/v1/principals/activity", json={"principal_ref": "returns"}).json()
    assert act["cancelled_erasures"] == 1
    # nothing happens before 48h
    rep = worker.run_once(now + timedelta(hours=47), checkpoint=False, sender=lambda *a: None)[str(api.tenant_id)]
    assert rep["timers"] == 0
    rep = worker.run_once(now + timedelta(hours=49), checkpoint=False, sender=lambda *a: None)[str(api.tenant_id)]
    assert rep["timers"] == 1
    created = api.get("/v1/audit/events", params={"action": "erasure.cascade.create"}).json()
    statuses = [api.get(f"/v1/erasure/cascade/{e['resource'].split(':')[1]}").json()["status"] for e in created]
    assert sorted(statuses) == ["cancelled", "running"]


def test_legal_hold_also_holds_processor_copies(seeded):
    """Found by the end-to-end journey: a hold on a person used to send the erasure to processors anyway."""
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="cust_hp"))
    hold = api.post("/v1/legal-holds", json={"reference": "LH-43", "reason": "regulator inquiry", "principal_ref": "cust_hp"}).json()
    c = api.post("/v1/erasure/cascade", json={"principal_ref": "cust_hp", "scope": {"purposes": ["marketing_email"]}}).json()
    plan = api.get(f"/v1/erasure/cascade/{c['cascade_id']}").json()
    assert {t["target"]: t["status"] for t in plan["plan"]} == {"system:crm-db": "excepted", "processor:mailer-co": "excepted"}
    assert plan["status"] == "on_hold"
    rel = api.post(f"/v1/legal-holds/{hold['hold_id']}/release").json()
    assert rel["resumed_cascades"] == [c["cascade_id"]]
    after = api.get(f"/v1/erasure/cascade/{c['cascade_id']}").json()
    assert {t["status"] for t in after["plan"]} == {"sent"}
