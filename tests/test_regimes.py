"""Per-law rule packs: GDPR, UK GDPR and CCPA/CPRA next to DPDP."""
from datetime import UTC, datetime, timedelta

import pytest
from conftest import consent_body
from test_platform_extensions import _login, mailbox  # noqa: F401  (fixture)

from dpdp import regimes


def _enable(api, *codes):
    r = api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": list(codes)})
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------ engine
def test_packs_load_and_dates():
    assert {"dpdp", "gdpr", "uk_gdpr", "ccpa"} <= set(regimes.packs())
    d = datetime(2026, 3, 31, 10, tzinfo=UTC)
    assert regimes.request_due("gdpr", "access", d).date().isoformat() == "2026-04-30"   # no 31 April: last day
    assert regimes.extended_due("gdpr", "access", d).date().isoformat() == "2026-06-30"  # one + two months
    # UK: 3 Oct 2026 is a Saturday, so the deadline moves to Monday 5 Oct (ICO guidance)
    assert regimes.request_due("uk_gdpr", "access", datetime(2026, 9, 3, tzinfo=UTC)).date().isoformat() == "2026-10-05"
    assert regimes.request_due("gdpr", "access", datetime(2026, 9, 3, tzinfo=UTC)).date().isoformat() == "2026-10-03"
    t = datetime(2026, 12, 17, tzinfo=UTC)  # Thursday
    assert regimes.request_due("ccpa", "access", t) == t + timedelta(days=45)
    assert regimes.extended_due("ccpa", "access", t) == t + timedelta(days=90)
    assert regimes.request_due("ccpa", "opt_out", t).date().isoformat() == "2027-01-07"  # 15 business days
    assert regimes.ack_due("ccpa", "erasure", t).date().isoformat() == "2026-12-31"      # 10 business days
    # DPDP is unchanged: DPDP_DSAR_SLA_DAYS (30), grievances never beyond 90 days
    assert regimes.request_due("dpdp", "access", t) == t + timedelta(days=30)


def test_holidays_count(monkeypatch):
    monkeypatch.setenv("DPDP_HOLIDAYS_CCPA", "2026-12-25,2027-01-01")
    t = datetime(2026, 12, 17, tzinfo=UTC)
    assert regimes.request_due("ccpa", "opt_out", t).date().isoformat() == "2027-01-11"


def test_dpdp_default_is_unchanged(seeded):
    api = seeded
    assert api.get("/v1/admin/regimes").json()["regimes"] == ["dpdp"]
    api.post("/v1/consent", json=consent_body(api, ref="in_1"))
    r = api.post("/v1/rights/requests", json={"principal_ref": "in_1", "type": "access"}).json()
    assert r["regime"] == "dpdp" and r["ack_due_at"] is None
    assert api.post("/v1/rights/requests", json={"principal_ref": "in_1", "type": "portability"}).json()["title"] == \
        "right_not_in_regime"
    assert api.post("/v1/purposes", json={"code": "billing_x", "title": "B", "lawful_basis": "contract",
                                          "data_categories": ["contact"]}).json()["title"] == "basis_not_allowed"


# ------------------------------------------------------------------ GDPR / UK GDPR
def test_gdpr_bases_rights_extension_and_pause(seeded):
    api = seeded
    _enable(api, "uk_gdpr", "dpdp")
    assert api.post("/v1/purposes", json={"code": "analytics_li", "title": "Product analytics",
                                          "lawful_basis": "legitimate_interests",
                                          "data_categories": ["usage"]}).json()["title"] == "basis_note_required"
    assert api.post("/v1/purposes", json={"code": "analytics_li", "title": "Product analytics",
                                          "lawful_basis": "legitimate_interests", "basis_note": "improving the service",
                                          "data_categories": ["usage"]}).status_code == 201
    assert api.post("/v1/purposes", json={"code": "invoicing", "title": "Invoicing", "lawful_basis": "contract",
                                          "data_categories": ["contact"]}).status_code == 201
    api.post("/v1/consent", json=consent_body(api, ref="uk_1"))
    v = api.get("/v1/consent/verify", params={"principal_ref": "uk_1", "purpose": "invoicing"}).json()
    assert v["decision"] == "allow" and v["basis"] == "contract"
    assert api.get("/v1/consent/verify", params={"principal_ref": "uk_1", "purpose": "analytics_li"}).json()["decision"] == "allow"

    # objection under Art. 21 stops legitimate-interests processing at once
    obj = api.post("/v1/rights/requests", json={"principal_ref": "uk_1", "type": "objection",
                                                "details": {"purposes": ["analytics_li"]}}).json()
    assert obj["regime"] == "uk_gdpr" and obj["status"] == "fulfilled"
    v = api.get("/v1/consent/verify", params={"principal_ref": "uk_1", "purpose": "analytics_li"}).json()
    assert v == {**v, "decision": "deny", "reason": "objected"}

    # portability: one month, roll to working day; extension to three months; stop the clock (Art. 12A)
    r = api.post("/v1/rights/requests", json={"principal_ref": "uk_1", "type": "portability"}).json()
    received = datetime.fromisoformat(r["received_at"])
    assert datetime.fromisoformat(r["due_at"]) == regimes.request_due("uk_gdpr", "portability", received)
    rid = r["request_id"]
    p = api.post(f"/v1/rights/requests/{rid}/await-requester", json={"what": "which of your two accounts"}).json()
    assert p["status"] == "awaiting_requester" and p["paused_at"]
    assert api.post(f"/v1/rights/requests/{rid}/extend", json={"reason": "many linked accounts"}).json()["title"] == \
        "request_paused"
    res = api.post(f"/v1/rights/requests/{rid}/resume").json()
    assert res["status"] == "in_progress" and datetime.fromisoformat(res["due_at"]) > datetime.fromisoformat(r["due_at"])
    e = api.post(f"/v1/rights/requests/{rid}/extend", json={"reason": "many linked accounts"}).json()
    assert e["extended_at"] and datetime.fromisoformat(e["due_at"]) >= regimes.extended_due("uk_gdpr", "portability", received)
    assert api.post(f"/v1/rights/requests/{rid}/extend", json={"reason": "again please"}).json()["title"] == "already_extended"

    # EU GDPR has no statutory stop-the-clock
    g = api.post("/v1/rights/requests", json={"principal_ref": "uk_1", "type": "access", "regime": "dpdp"}).json()
    assert g["regime"] == "dpdp"
    assert api.post("/v1/rights/requests", json={"principal_ref": "uk_1", "type": "access", "regime": "gdpr"}).json()["title"] == \
        "regime_not_enabled"
    # a law cannot be switched off while purposes rely on its bases
    assert api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": ["dpdp"]}).json()["title"] == "basis_in_use"


def test_gdpr_breach_duties(seeded):
    api = seeded
    _enable(api, "dpdp", "gdpr")
    aware = datetime.now(UTC) - timedelta(hours=1)
    inc = api.post("/v1/breaches", json={"title": "Laptop stolen", "detected_at": aware.isoformat(), "aware_at": aware.isoformat(),
                                         "nature": "loss", "data_categories": ["contact"]}).json()
    duties = {(o["regime"], o["recipient"]): o for o in inc["obligations"]}
    assert set(duties) == {("dpdp", "principals"), ("dpdp", "regulator"), ("gdpr", "regulator"), ("gdpr", "principals")}
    sa = duties[("gdpr", "regulator")]
    assert datetime.fromisoformat(sa["due_at"]) == aware + timedelta(hours=72)
    assert duties[("gdpr", "principals")]["due_rule"] == "without_undue_delay"
    iid = inc["incident_id"]
    from dpdp import worker
    worker.run_timers(api.tenant_id, datetime.now(UTC) + timedelta(hours=72))
    import psycopg
    from conftest import OWNER_DSN
    with psycopg.connect(OWNER_DSN) as c:
        entries = [r[0] for r in c.execute("SELECT entry FROM breach.timeline WHERE incident_id=%s", (iid,))]
    assert any("(gdpr): deadline reached" in e for e in entries), entries
    closed = api.patch(f"/v1/breaches/{iid}", json={"status": "closed"}).json()
    assert closed["title"] in ("detailed_report_pending", "obligations_open")
    done = api.post(f"/v1/breaches/{iid}/obligations/{sa['obligation_id']}",
                    json={"status": "done", "note": "Filed with the authority, ref SA-123"}).json()
    assert next(o for o in done["obligations"] if o["obligation_id"] == sa["obligation_id"])["status"] == "done"


# ------------------------------------------------------------------ CCPA / CPRA
@pytest.fixture()
def ccpa(seeded):
    api = seeded
    _enable(api, "ccpa", "dpdp")
    assert api.post("/v1/purposes", json={"code": "ad_partners", "title": "Sharing with ad partners", "lawful_basis": "notice",
                                          "opt_out_category": "share", "data_categories": ["behavioural"]}).status_code == 201
    assert api.post("/v1/purposes", json={"code": "precise_geo", "title": "Store finder", "lawful_basis": "notice",
                                          "opt_out_category": "sensitive", "data_categories": ["location"]}).status_code == 201
    api.post("/v1/consent", json=consent_body(api, ref="ca_1", contact={"email": "ca_1@mail.example"}))
    api.post("/v1/consent", json=consent_body(api, ref="ca_2"))
    return api


def test_ccpa_gpc_and_do_not_sell(ccpa):
    api = ccpa
    q = {"principal_ref": "ca_1", "purpose": "ad_partners"}
    assert api.get("/v1/consent/verify", params=q).json()["decision"] == "allow"
    g = api.get("/v1/consent/verify", params={**q, "gpc": "true"}).json()
    assert g["decision"] == "deny" and g["reason"] == "gpc_opt_out" and g["opt_out_honoured"]
    # the signal sticks: later checks without it are still denied, and the status can be shown to the consumer
    assert api.get("/v1/consent/verify", params=q).json()["reason"] == "opted_out"
    st = api.get("/v1/privacy/opt-outs", params={"principal_ref": "ca_1"}).json()
    assert st["sale_share"] and st["opted_out"][0]["source"] == "gpc"
    comply_by = datetime.fromisoformat(st["opted_out"][0]["comply_by"])
    assert comply_by > datetime.now(UTC) + timedelta(days=18)  # 15 business days
    events = [e["action"] for e in api.get("/v1/audit/events").json()]
    assert "privacy.opt_out.sale_share" in events
    # unrelated purposes are untouched
    assert api.get("/v1/consent/verify", params={"principal_ref": "ca_1", "purpose": "order_fulfilment"}).json()["decision"] == "allow"
    # opting back in is the consumer's own action
    assert api.post("/v1/privacy/opt-outs/revoke", json={"principal_ref": "ca_1", "kind": "sale_share"}).json()["revoked"] == 1
    assert api.get("/v1/consent/verify", params=q).json()["decision"] == "allow"


def test_ccpa_requests_and_limit_sensitive(ccpa):
    api = ccpa
    r = api.post("/v1/rights/requests", json={"principal_ref": "ca_2", "type": "access"}).json()
    assert r["regime"] == "ccpa" and r["ack_due_at"]
    received = datetime.fromisoformat(r["received_at"])
    assert datetime.fromisoformat(r["due_at"]) == received + timedelta(days=45)
    assert any(e["event"] == "acknowledged" for e in r["sla_events"])
    e = api.post(f"/v1/rights/requests/{r['request_id']}/extend", json={"reason": "records in archived systems"}).json()
    assert datetime.fromisoformat(e["due_at"]) == received + timedelta(days=90)
    assert api.post(f"/v1/rights/requests/{r['request_id']}/await-requester", json={"what": "anything"}).json()["title"] == \
        "pause_not_allowed"
    lim = api.post("/v1/rights/requests", json={"principal_ref": "ca_2", "type": "limit_sensitive"}).json()
    assert lim["status"] == "fulfilled"
    v = api.get("/v1/consent/verify", params={"principal_ref": "ca_2", "purpose": "precise_geo"}).json()
    assert v["decision"] == "deny" and v["reason"] == "limited_by_principal"
    # opt-out by API for someone we hold nothing else on still sticks
    o = api.post("/v1/privacy/opt-outs", json={"principal_ref": "new_visitor_9", "kind": "sale_share"})
    assert o.status_code == 201 and o.json()["new"]
    assert api.post("/v1/privacy/opt-outs", json={"principal_ref": "new_visitor_9", "kind": "sale_share"}).json()["new"] is False


def test_ccpa_breach_attorney_general_follows_notice(ccpa):
    api = ccpa
    aware = datetime.now(UTC) - timedelta(days=1)
    inc = api.post("/v1/breaches", json={"title": "Credential stuffing", "detected_at": aware.isoformat(),
                                         "aware_at": aware.isoformat(), "nature": "unauthorised_access",
                                         "data_categories": ["contact"]}).json()
    d = {(o["regime"], o["recipient"]): o for o in inc["obligations"]}
    people, ag = d[("ccpa", "principals")], d[("ccpa", "attorney_general")]
    assert datetime.fromisoformat(people["due_at"]) == aware + timedelta(days=30)
    assert ag["due_at"] is None and ag["due_rule"] == "after:principals_notified"
    out = api.post(f"/v1/breaches/{inc['incident_id']}/obligations/{people['obligation_id']}",
                   json={"status": "done", "note": "Letters mailed to 812 residents"}).json()
    ag = next(o for o in out["obligations"] if o["obligation_id"] == ag["obligation_id"])
    people = next(o for o in out["obligations"] if o["obligation_id"] == people["obligation_id"])
    assert datetime.fromisoformat(ag["due_at"]) == datetime.fromisoformat(people["done_at"]) + timedelta(days=15)


def test_portal_privacy_choices(ccpa, mailbox):  # noqa: F811
    api = ccpa
    email, _ = mailbox
    h = _login(api, "ca_1@mail.example", email)
    me = api.c.get(f"/v1/portal/{api.slug}/me", headers=h).json()
    assert me["privacy_choices"] == {**me["privacy_choices"], "available": True, "sale_share": False}
    assert {"type": "opt_out", "label": "Do not sell or share my personal information"} in me["rights"]
    r = api.c.post(f"/v1/portal/{api.slug}/me/privacy-choices", headers=h,
                   json={"kind": "sale_share", "opted_out": True, "gpc": True}).json()
    assert r["sale_share"] and r["opt_outs"][0]["source"] == "gpc"
    assert api.get("/v1/consent/verify", params={"principal_ref": "ca_1", "purpose": "ad_partners"}).json()["decision"] == "deny"
    r = api.c.post(f"/v1/portal/{api.slug}/me/privacy-choices", headers=h, json={"kind": "sale_share", "opted_out": False}).json()
    assert not r["sale_share"]
    # the CCPA purposes rely on "notice", so CCPA cannot be switched off under them
    assert api.c.put("/v1/admin/regimes", headers=api.h, json={"regimes": ["dpdp"]}).json()["bases"] == ["notice"]


def test_dpdp_portal_payload_unchanged(seeded, mailbox):  # noqa: F811
    api = seeded
    email, _ = mailbox
    api.post("/v1/consent", json=consent_body(api, ref="in_9", contact={"email": "in_9@mail.example"}))
    me = api.c.get(f"/v1/portal/{api.slug}/me", headers=_login(api, "in_9@mail.example", email)).json()
    assert set(me) == {"data_fiduciary", "dpo_contact", "locale", "is_minor", "consents", "legitimate_uses", "requests",
                       "nomination", "children"}
