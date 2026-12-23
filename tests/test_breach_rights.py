from datetime import UTC, datetime, timedelta

from conftest import consent_body


def test_breach_lifecycle(seeded):
    from dpdp import worker
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="victim_1"))
    api.post("/v1/consent", json=consent_body(api, ref="victim_2"))
    aware = datetime.now(UTC) - timedelta(hours=1)
    r = api.post("/v1/breaches", json={
        "title": "Exposed S3 bucket", "detected_at": aware.isoformat(), "aware_at": aware.isoformat(),
        "nature": "unauthorised_disclosure", "data_categories": ["contact", "financial"],
        "affected_principals_est": 25000, "data_encrypted": False, "locations": ["Mumbai DC"]})
    assert r.status_code == 201, r.text
    inc = r.json()
    assert inc["severity"] in ("high", "critical")
    assert 70 < inc["clock"]["hours_remaining"] <= 71.01
    iid = inc["incident_id"]
    assert api.post(f"/v1/breaches/{iid}/affected", json={"principal_refs": ["victim_1", "victim_2", "ghost"],
                                                          "data_categories": ["contact"]}).json()["matched"] == 2

    d = api.post(f"/v1/breaches/{iid}/intimations", json={"recipient": "principals", "facts": {
        "description": "An unsecured storage bucket exposed contact details",
        "consequences": "Possible phishing", "mitigation": "Bucket secured, keys rotated",
        "safety_steps": "Beware of calls asking for OTPs"}}).json()
    assert d["ready_for_approval"], d["missing_fields"]
    # approval requires the approve scope
    assert api.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/send").json()["title"] == "not_approved"
    dpo = api.post("/v1/admin/api-clients", json={"name": "dpo", "scopes": ["breach:approve", "breach:admin"]}).json()
    h = {"Authorization": f"Bearer {dpo['api_key']}"}
    assert api.c.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/approve", headers=h).status_code == 200
    sent = api.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/send").json()
    assert sent["principal_notices"] == 2

    b = api.post(f"/v1/breaches/{iid}/intimations", json={"recipient": "board_initial", "facts": {
        "description": "Unsecured bucket", "likely_impact": "Phishing risk"}}).json()
    assert b["ready_for_approval"], b["missing_fields"]
    detailed = api.post(f"/v1/breaches/{iid}/intimations", json={"recipient": "board_detailed", "facts": {}}).json()
    assert "facts" in detailed["missing_fields"]
    r = api.c.post(f"/v1/breaches/{iid}/intimations/{detailed['intimation_id']}/approve", headers=h)
    assert r.status_code == 422

    ext = api.post(f"/v1/breaches/{iid}/extensions", json={"reason": "Forensics vendor needs more time",
                                                           "requested_until": (aware + timedelta(hours=120)).isoformat()}).json()
    view = api.get(f"/v1/breaches/{iid}").json()
    assert view["clock"]["report_due_effective_at"] == view["clock"]["report_due_at"]  # pending: clock unchanged
    api.post(f"/v1/breaches/{iid}/extensions/{ext['extension_id']}/decision",
             json={"decision": "granted", "granted_until": (aware + timedelta(hours=120)).isoformat()})
    assert api.get(f"/v1/breaches/{iid}").json()["clock"]["hours_remaining"] > 100

    worker.run_once(datetime.now(UTC) + timedelta(hours=200), checkpoint=False, sender=lambda *a: None)
    reminders = api.get("/v1/audit/events", params={"action": "breach.reminder"}).json()
    assert len(reminders) == 4
    pack = api.get(f"/v1/breaches/{iid}/evidence-pack").json()
    assert pack["signature"] and len(pack["evidence"]["timeline"]) >= 6


def test_dsar_access_correction_and_sla(seeded):
    from dpdp import worker
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="asker"))
    r = api.post("/v1/rights/requests", json={"principal_ref": "asker", "type": "access"})
    assert r.status_code == 201
    req = r.json()
    assert req["status"] == "in_progress" and len(req["tasks"]) == 2
    rep = api.get(f"/v1/rights/requests/{req['request_id']}/access-report").json()
    assert rep["shared_with"][0]["processor"] == "Mailer Co Pvt Ltd"
    assert api.post(f"/v1/rights/requests/{req['request_id']}/close",
                    json={"status": "fulfilled", "summary": "done"}).json()["title"] == "tasks_open"
    for t in req["tasks"]:
        api.post(f"/v1/rights/requests/{req['request_id']}/tasks/{t['task_id']}", json={"status": "done"})
    closed = api.post(f"/v1/rights/requests/{req['request_id']}/close", json={"status": "fulfilled", "summary": "Sent"}).json()
    assert closed["status"] == "fulfilled"

    g = api.post("/v1/rights/requests", json={"principal_ref": "asker", "type": "grievance",
                                              "details": {"subject": "Spam", "description": "still getting emails"}}).json()
    assert g["reference_no"].startswith("GRV-")
    due = datetime.fromisoformat(g["due_at"])
    assert due - datetime.fromisoformat(g["received_at"]) <= timedelta(days=90)
    worker.run_once(due + timedelta(minutes=1), checkpoint=False, sender=lambda *a: None)
    after = api.get(f"/v1/rights/requests/{g['request_id']}").json()
    assert [e["event"] for e in after["sla_events"]] == ["warn_50", "warn_80", "breached", "escalated_sla_breached"]
    assert after["escalation_level"] == 1


def test_nomination_and_nominee_gate(seeded):
    api = seeded
    api.post("/v1/consent", json=consent_body(api, ref="nom_owner"))
    r = api.post("/v1/rights/requests", json={"principal_ref": "nom_owner", "type": "nomination",
                                              "details": {"nominee_name": "Asha", "nominee_contact": {"mobile": "+919800000000"}}})
    assert r.json()["status"] == "fulfilled"
    r = api.post("/v1/rights/requests", json={"principal_ref": "nom_owner", "type": "access", "acting_as": "nominee",
                                              "actor_ref": "asha_ref"})
    assert r.json()["title"] == "nomination_not_invoked"


def test_breach_reported_after_deadline_still_alerts(seeded):
    """Found by the end-to-end journey: an incident recorded after its 72 hours had passed got no reminder at all."""
    from dpdp import worker
    api = seeded
    aware = datetime.now(UTC) - timedelta(hours=73)
    inc = api.post("/v1/breaches", json={"title": "Reported late", "detected_at": aware.isoformat(), "aware_at": aware.isoformat(),
                                         "nature": "unauthorised_access", "data_categories": ["contact"]}).json()
    worker.run_timers(api.tenant_id, datetime.now(UTC) + timedelta(seconds=1))
    fired = api.get("/v1/audit/events", params={"action": "breach.reminder"}).json()
    mine = [e for e in fired if e["resource"] == f"breach:{inc['reference_no']}"]
    assert [e["details"]["hours_left"] for e in mine] == [0]
