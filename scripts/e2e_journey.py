#!/usr/bin/env python3
"""End-to-end journey test: drives a running deployment through every module the way a Data Fiduciary would.

Run it against a NEW, empty tenant (create one with scripts/bootstrap.py) on any deployment: your laptop, staging,
or production before go-live. It talks to the platform only over HTTPS with the tenant's admin API key, the same as
your own applications do, so it also proves the proxy, TLS and the API replicas behind it.

    python scripts/e2e_journey.py --base https://privacy.example.in --api-key <admin key> --slug <tenant slug> \\
        [--cacert tls.crt | --insecure] [--otp-cmd "<shell command that prints the file outbox>"] \\
        [--worker-wait 120] [--report journey.json]

The journey (each step prints PASS or FAIL, and the exit code is the number of failed steps):

  1  setup        laws, purposes, a notice in all 22 scheduled languages plus English, systems, a processor, assets
  2  consent      record, verify, signed receipt, withdraw, downstream halt acknowledgements, history chain
  3  rights       access request with its report, correction (no clock pause under DPDP), grievance, GDPR extension
  4  erasure      erasure request, cascade plan with a statutory exception, receipts from each system, journal
  5  legal hold   a hold blocks an erasure, releasing it lets the erasure run
  6  breach       incident, affected people, maker-checker approval of the notice to people, Board intimation
  7  laws         GDPR, CCPA (Global Privacy Control, opt-outs) and CERT-In (6-hour report facts)
  8  security     CERT-In contact, protected system under IT Act s.70, personnel, evidence of activities
  9  portal       a Data Principal signs in with a one-time code, withdraws and grants consent, raises a grievance
 10  worker       the background worker fires deadline timers on its own (waits up to --worker-wait seconds)
 11  overview     compliance overview scores, gaps and the activity dashboard
 12  audit        hash chain verifies, a signed export verifies independently with scripts/verify_audit_export.py

It creates only fictitious data. Use a test tenant: the data cannot be deleted afterwards (the audit log is append-only).
Needs Python 3.11+ and nothing else; step 12 also uses the `cryptography` package when it is installed.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import subprocess  # nosec B404 - runs only the operator's own --otp-cmd
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

LOCALES = ["en-IN", "as-IN", "bn-IN", "brx-IN", "doi-IN", "gu-IN", "hi-IN", "kn-IN", "ks-IN", "kok-IN", "mai-IN", "ml-IN",
           "mni-IN", "mr-IN", "ne-IN", "or-IN", "pa-IN", "sa-IN", "sat-IN", "sd-IN", "ta-IN", "te-IN", "ur-IN"]


class Failed(AssertionError):
    pass


def check(cond, msg: str) -> None:
    if not cond:
        raise Failed(msg)


class Api:
    def __init__(self, base: str, key: str | None, ctx: ssl.SSLContext | None):
        self.base, self.key, self.ctx = base.rstrip("/"), key, ctx
        self.calls = 0
        self.slowest: tuple[float, str] = (0.0, "")

    def call(self, method: str, path: str, body=None, *, params: dict | None = None, token: str | None = None, anon: bool = False,
             expect: tuple[int, ...] = (200, 201, 202), raw: bool = False):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {"Accept": "application/json"}
        auth = None if anon else (token or self.key)
        if auth:
            headers["Authorization"] = f"Bearer {auth}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 - operator's URL
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.ctx) as r:  # noqa: S310  # nosec B310
                status, payload = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, payload = e.code, e.read()
        took = time.monotonic() - t0
        self.calls += 1
        if took > self.slowest[0]:
            self.slowest = (took, f"{method} {path}")
        if status not in expect:
            raise Failed(f"{method} {path} -> {status}: {payload[:300].decode(errors='replace')}")
        if raw:
            return payload
        return json.loads(payload) if payload else None

    def get(self, path, **params):
        return self.call("GET", path, params=params or None)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body if body is not None else {}, **kw)

    def put(self, path, body):
        return self.call("PUT", path, body)



def iso(dt: datetime) -> str:
    return dt.isoformat()


class Journey:
    def __init__(self, api: Api, slug: str, otp_cmd: str | None, worker_wait: int):
        self.api, self.slug, self.otp_cmd, self.worker_wait = api, slug, otp_cmd, worker_wait
        self.run_id = uuid.uuid4().hex[:6]
        self.now = datetime.now(UTC)
        self.s: dict = {}

    def ref(self, name: str) -> str:
        return f"e2e_{self.run_id}_{name}"

    def consent(self, name: str, decisions=None, **extra) -> dict:
        return self.api.post("/v1/consent", {
            "principal_ref": self.ref(name), "locale": "en-IN", "captured_via": "web_sdk", "occurred_at": iso(self.now),
            "notice": {"code": "web_signup", "version": 1, "content_hash": self.s["content_hash"]},
            "decisions": decisions or [{"purpose": "order_fulfilment", "status": "granted"},
                                       {"purpose": "marketing_email", "status": "granted"},
                                       {"purpose": "personalised_ads", "status": "denied"}],
            "contact": {"email": f"{self.ref(name)}@example.com"}, "evidence": {"ui_action": "checkbox", "e2e": True},
            **extra})

    def verify(self, name: str, purpose: str, **kw) -> dict:
        return self.api.get("/v1/consent/verify", principal_ref=self.ref(name), purpose=purpose, **kw)

    # 1 ------------------------------------------------------------------------------------------------------------
    def setup(self):
        a = self.api
        check(a.get("/healthz") is not None, "health check failed")
        check(not a.get("/v1/purposes"), "this tenant already has purposes: run the journey on a new, empty tenant")
        a.put("/v1/admin/regimes", {"regimes": ["dpdp", "gdpr", "ccpa", "cert_in", "it_act_70"]})
        for p in [dict(code="order_fulfilment", title="Deliver your orders", data_categories=["contact", "address"], is_essential=True),
                  dict(code="marketing_email", title="Offers by email", data_categories=["contact"]),
                  dict(code="personalised_ads", title="Personalised ads", data_categories=["behavioural"],
                       tags=["profiling", "targeted_ads"]),
                  dict(code="fraud_prevention", title="Fraud prevention", lawful_basis="legitimate_use",
                       legitimate_use_clause="s.7(i) compliance with law", data_categories=["transaction"]),
                  dict(code="eu_invoicing", title="Invoicing EU customers", lawful_basis="contract", data_categories=["invoices"]),
                  dict(code="ca_ad_partners", title="Sharing with ad partners", lawful_basis="notice",
                       opt_out_category="share", data_categories=["behavioural"])]:
            a.post("/v1/purposes", p)
        body = {"title": "{t}", "description": "We use your data only for {t} and keep it no longer than needed.",
                "data_items": ["name", "email"], "services_enabled": "{t}",
                "withdraw_url": "https://shop.example/privacy", "rights_url": "https://shop.example/privacy/rights"}
        items = [{"purpose": code, "locale": loc, "body": {k: v.format(t=title) if isinstance(v, str) else v for k, v in body.items()},
                  "translator_attestation": {"translator": "E2E placeholder", "reviewed": False}}
                 for code, title in [("order_fulfilment", "Deliver your orders"), ("marketing_email", "Offers by email"),
                                     ("personalised_ads", "Personalised ads")] for loc in LOCALES]
        a.post("/v1/notices", {"notice_code": "web_signup", "items": items})
        self.s["content_hash"] = a.post("/v1/notices/web_signup/versions/1/publish")["content_hash"]
        public = a.call("GET", f"/v1/public/{self.slug}/notices/web_signup", params={"locale": "hi-IN"}, anon=True)
        check(public, "published notice is not readable on the public URL")
        for code, kind in [("crm", "internal_app"), ("mailer-hook", "processor")]:
            a.post("/v1/admin/subscribers", {"code": code, "kind": kind, "topics": ["consent.v1", "erasure.v1"]})
        a.post("/v1/processors", {"code": "mailer-co", "legal_name": "Mailer Co Pvt Ltd", "subscriber_code": "mailer-hook",
                                  "processing_locations": ["IN"]})
        a.post("/v1/inventory/systems", {"code": "crm-db", "kind": "postgres", "owner_team": "crm", "subscriber_code": "crm"})
        a.post("/v1/inventory/systems", {"code": "billing", "kind": "postgres", "owner_team": "finance"})
        a.post("/v1/inventory/assets", {"system_code": "crm-db", "locator": "public.customers.email", "data_category": "contact",
                                        "purposes": ["marketing_email", "order_fulfilment"], "shared_with_processors": ["mailer-co"]})
        a.post("/v1/inventory/assets", {"system_code": "billing", "locator": "public.invoices", "data_category": "invoices",
                                        "purposes": ["order_fulfilment"]})
        a.post("/v1/retention-policies", {"code": "gst-invoices", "data_categories": ["invoices"], "basis": "statutory",
                                          "duration": "P8Y", "action": "erase",
                                          "statutory_overrides": [{"law": "CGST Act s.36", "categories": ["invoices"], "retain": "P8Y"}]})
        ropa = a.get("/v1/inventory/ropa")
        check(any(r.get("processors") for r in ropa), "RoPA does not show the processor")
        return f"{len(items)} notice items, RoPA has {len(ropa)} purposes"

    # 2 ------------------------------------------------------------------------------------------------------------
    def consent_flow(self):
        a = self.api
        rec = self.consent("alice")
        check({x["purpose"]: x["status"] for x in rec["artifacts"]}["marketing_email"] == "granted", "consent not recorded")
        check(a.post("/v1/consent/receipts/verify", {"receipt_signature": rec["receipt_signature"]})["valid"],
              "signed consent receipt does not verify")
        check(self.verify("alice", "marketing_email")["decision"] == "allow", "verify should allow a granted purpose")
        check(self.verify("alice", "personalised_ads")["decision"] == "deny", "verify should deny a refused purpose")
        check(self.verify("nobody", "fraud_prevention")["basis"] == "legitimate_use", "legitimate use should need no consent")
        batch = a.post("/v1/consent/verify:batch", {"checks": [{"principal_ref": self.ref("alice"), "purpose": "marketing_email"},
                                                               {"principal_ref": self.ref("alice"), "purpose": "personalised_ads"}]})
        check([r["decision"] for r in batch["results"]] == ["allow", "deny"], f"batch verify wrong: {batch}")
        wd = a.post("/v1/consent/withdraw", {"principal_ref": self.ref("alice"), "purposes": ["marketing_email"]})["withdrawn"][0]
        check({c["consumer"] for c in wd["halt_ack_required"]} == {"crm", "mailer-hook"}, "withdrawal did not reach every consumer")
        check(self.verify("alice", "marketing_email")["reason"] == "withdrawn", "withdrawal not effective at once")
        check(self.verify("alice", "marketing_email", at=rec["recorded_at"])["decision"] == "allow", "point-in-time verify wrong")
        for sub in ("crm", "mailer-hook"):
            a.post(f"/v1/consent/withdrawals/{wd['artifact_id']}/ack", {"subscriber_code": sub, "detail": {"e2e": True}})
        check(a.get(f"/v1/consent/withdrawals/{wd['artifact_id']}")["all_halted"], "halt acknowledgements not recorded")
        hist = a.get("/v1/consent/history", principal_ref=self.ref("alice"))
        check(all(c["valid"] for c in hist["chains"].values()), "consent hash chain does not verify")
        pending = a.get("/v1/admin/deliveries")
        check(len(pending) > 0, "no events queued for the pull-based subscribers")
        return f"{len(hist['artifacts'])} artifacts in the chain, {len(pending)} events waiting for subscribers"

    # 3 ------------------------------------------------------------------------------------------------------------
    def rights_flow(self):
        a = self.api
        self.consent("bob")
        req = a.post("/v1/rights/requests", {"principal_ref": self.ref("bob"), "type": "access"})
        check(req["status"] == "in_progress" and req["tasks"], "access request did not create tasks")
        rep = a.get(f"/v1/rights/requests/{req['request_id']}/access-report")
        check(rep["shared_with"] and rep["shared_with"][0]["processor"] == "Mailer Co Pvt Ltd", "access report misses the processor")
        early = a.call("POST", f"/v1/rights/requests/{req['request_id']}/close", {"status": "fulfilled", "summary": "x"},
                       expect=(409, 422))
        check(early["title"] == "tasks_open", "a request with open tasks could be closed")
        for t in req["tasks"]:
            a.post(f"/v1/rights/requests/{req['request_id']}/tasks/{t['task_id']}", {"status": "done"})
        check(a.post(f"/v1/rights/requests/{req['request_id']}/close", {"status": "fulfilled", "summary": "Report sent"})["status"]
              == "fulfilled", "access request did not close")
        corr = a.post("/v1/rights/requests", {"principal_ref": self.ref("bob"), "type": "correction",
                                              "details": {"fields": {"address": "12 MG Road, Pune"}}})
        refused = a.call("POST", f"/v1/rights/requests/{corr['request_id']}/await-requester",
                         {"what": "Please confirm the PIN code"}, expect=(409,))
        check(refused["title"] == "pause_not_allowed", "DPDP has no stop-the-clock rule, but the deadline was paused")
        g = a.post("/v1/rights/requests", {"principal_ref": self.ref("bob"), "type": "grievance",
                                           "details": {"subject": "Spam", "description": "still getting emails"}})
        check(g["reference_no"].startswith("GRV-"), "grievance has no GRV reference")
        gd = a.post("/v1/rights/requests", {"principal_ref": self.ref("bob"), "type": "portability", "regime": "gdpr"})
        due0 = datetime.fromisoformat(gd["due_at"])
        ext = a.post(f"/v1/rights/requests/{gd['request_id']}/extend", {"reason": "Records spread across archived systems"})
        check(datetime.fromisoformat(ext["due_at"]) > due0 + timedelta(days=50), "GDPR extension did not add two months")
        return f"access closed, correction (clock pause refused under DPDP), {g['reference_no']}, GDPR request extended to {ext['due_at'][:10]}"

    # 4 ------------------------------------------------------------------------------------------------------------
    def erasure_flow(self):
        a = self.api
        self.consent("carol")
        r = a.post("/v1/rights/requests", {"principal_ref": self.ref("carol"), "type": "erasure"})
        cascades = a.get("/v1/erasure/cascades")
        cid = next(c["cascade_id"] for c in cascades if c.get("request_id") == r["request_id"]) if cascades and "request_id" in cascades[0] \
            else cascades[0]["cascade_id"]
        plan = a.get(f"/v1/erasure/cascade/{cid}")
        targets = {t["target"]: t for t in plan["plan"]}
        check(targets["system:billing"]["status"] == "excepted", "statutory retention did not except billing")
        check(targets["system:crm-db"]["status"] == "sent" and targets["processor:mailer-co"]["status"] == "sent",
              "erasure was not sent to the CRM and the processor")
        check(self.verify("carol", "marketing_email")["decision"] == "deny", "erasure did not withdraw consent")
        for t in plan["plan"]:
            if t["status"] == "sent":
                a.post("/v1/erasure/receipts", {"task_id": t["task_id"], "result": "erased", "records_affected": 1,
                                                "systems": [t["target"]], "completed_at": iso(datetime.now(UTC))})
        final = a.get(f"/v1/erasure/cascade/{cid}")
        check(final["status"] in ("completed", "partially_completed"), f"cascade did not complete: {final['status']}")
        req = a.get(f"/v1/rights/requests/{r['request_id']}")
        check(req["status"] in ("fulfilled", "partially_fulfilled"), f"erasure request not closed: {req['status']}")
        return f"cascade {final['status']}, request {req['status']}, billing kept under CGST Act s.36"

    # 5 ------------------------------------------------------------------------------------------------------------
    def legal_hold_flow(self):
        a = self.api
        self.consent("dave")
        hold = a.post("/v1/legal-holds", {"reference": f"CS-{self.run_id}", "reason": "Consumer court case",
                                          "principal_ref": self.ref("dave")})
        c = a.post("/v1/erasure/cascade", {"principal_ref": self.ref("dave"),
                                           "scope": {"purposes": ["marketing_email"], "systems": ["crm-db"]}})
        check(c["status"] in ("blocked", "on_hold", "held"), f"legal hold did not block erasure: {c['status']}")
        a.post(f"/v1/legal-holds/{hold['hold_id']}/release")
        after = a.get(f"/v1/erasure/cascade/{c['cascade_id']}")
        check(after["status"] != c["status"], "releasing the hold did not resume the erasure")
        return f"blocked as '{c['status']}', then '{after['status']}' after release"

    # 6 ------------------------------------------------------------------------------------------------------------
    def breach_flow(self):
        a = self.api
        for n in ("v1", "v2"):
            self.consent(n)
        aware = datetime.now(UTC) - timedelta(hours=1)
        inc = a.post("/v1/breaches", {"title": "E2E: exposed storage bucket", "detected_at": iso(aware), "aware_at": iso(aware),
                                      "nature": "unauthorised_disclosure", "data_categories": ["contact"],
                                      "affected_principals_est": 2, "data_encrypted": False, "locations": ["Mumbai DC"],
                                      "is_drill": True})
        iid = inc["incident_id"]
        check(70 < inc["clock"]["hours_remaining"] <= 71.1, f"72-hour clock wrong: {inc['clock']}")
        matched = a.post(f"/v1/breaches/{iid}/affected", {"principal_refs": [self.ref("v1"), self.ref("v2"), self.ref("ghost")],
                                                          "data_categories": ["contact"]})["matched"]
        check(matched == 2, f"expected 2 affected people, got {matched}")
        d = a.post(f"/v1/breaches/{iid}/intimations", {"recipient": "principals", "facts": {
            "description": "A storage bucket exposed contact details", "consequences": "Possible phishing",
            "mitigation": "Bucket secured, keys rotated", "safety_steps": "Ignore calls asking for OTPs"}})
        check(d["ready_for_approval"], f"notice not ready: {d.get('missing_fields')}")
        blocked = a.call("POST", f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/send", expect=(403, 409, 422))
        check(blocked["title"] == "not_approved", "notice went out without approval")
        dpo = a.post("/v1/admin/api-clients", {"name": f"e2e-dpo-{self.run_id}", "scopes": ["breach:approve", "breach:admin"],
                                               "expires_in_days": 1})
        a.call("POST", f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/approve", token=dpo["api_key"])
        sent = a.post(f"/v1/breaches/{iid}/intimations/{d['intimation_id']}/send")
        check(sent["principal_notices"] == 2, f"expected 2 notices, got {sent}")
        b = a.post(f"/v1/breaches/{iid}/intimations", {"recipient": "board_initial", "facts": {
            "description": "Unsecured bucket", "likely_impact": "Phishing risk"}})
        check(b["ready_for_approval"], "Board intimation missing fields")
        pack = a.get(f"/v1/breaches/{iid}/evidence-pack")
        check(pack, "no evidence pack")
        a.post(f"/v1/admin/api-clients/{dpo['client_id']}/revoke")
        self.s["incident"] = iid
        return f"{inc['reference_no']}: 2 people notified after DPO approval, Board intimation drafted"

    # 7 ------------------------------------------------------------------------------------------------------------
    def laws_flow(self):
        a = self.api
        self.consent("eve")
        v = self.verify("eve", "ca_ad_partners", gpc="true")
        check(v["decision"] == "deny", "Global Privacy Control did not opt the person out")
        opt = a.get("/v1/privacy/opt-outs", principal_ref=self.ref("eve"))
        check(opt, "GPC opt-out not recorded")
        a.post("/v1/privacy/opt-outs", {"principal_ref": self.ref("frank"), "kind": "sale_share"})
        c = a.post("/v1/rights/requests", {"principal_ref": self.ref("eve"), "type": "access", "regime": "ccpa"})
        days = (datetime.fromisoformat(c["due_at"]) - datetime.fromisoformat(c["received_at"])).days
        check(44 <= days <= 45, f"CCPA deadline should be 45 days, got {days}")
        a.post("/v1/security/contacts", {"role": "cert_in_poc", "name": "R. Iyer", "designation": "CISO",
                                         "email": "soc@shop.example", "phone": "+91 22 4000 0000"})
        cats = a.get("/v1/regimes/cert_in")["incident_categories"]
        noticed = datetime.now(UTC) - timedelta(minutes=30)
        inc = a.post("/v1/breaches", {"title": "E2E: ransomware on a file server", "detected_at": iso(noticed),
                                      "aware_at": iso(noticed), "nature": "unavailability", "data_categories": ["contact"],
                                      "cyber_category": cats[4], "is_drill": True})
        duty = next(o for o in inc["obligations"] if o["regime"] == "cert_in")
        check(abs((datetime.fromisoformat(duty["due_at"]) - (noticed + timedelta(hours=6))).total_seconds()) < 2,
              "CERT-In report is not due 6 hours after noticing")
        facts = a.get(f"/v1/breaches/{inc['incident_id']}/cert-in-report")
        check(facts["point_of_contact"]["name"] == "R. Iyer", "CERT-In report misses the point of contact")
        return f"GPC honoured, CCPA due in {days} days, CERT-In report due {duty['due_at'][11:16]} UTC"

    # 8 ------------------------------------------------------------------------------------------------------------
    def security_flow(self):
        a = self.api
        a.post("/v1/security/protected-systems", {"code": f"core-{self.run_id}", "name": "Core banking (E2E)",
                                                  "notification_ref": "S.O. 0000(E) (test)", "sector": "BFSI"})
        g = a.post(f"/v1/security/protected-systems/core-{self.run_id}/personnel",
                   {"person": "A. Rao", "role": "DBA", "access_level": "administrator"})
        a.post("/v1/security/activities", {"activity": "isms_review", "performed_at": iso(datetime.now(UTC) - timedelta(days=3)),
                                           "summary": "E2E evidence", "outcome": "ok"})
        a.post(f"/v1/security/protected-systems/core-{self.run_id}/personnel-review",
               {"keep": [g["grant_id"]], "summary": "Yearly review (E2E)"})
        comp = a.get("/v1/security/compliance")
        check(set(comp["enabled"]) >= {"cert_in", "it_act_70"}, "security packs not enabled")
        return "gaps: " + ", ".join(f"{p['regime']} {p['gaps']}" for p in comp["packs"])

    # 9 ------------------------------------------------------------------------------------------------------------
    def portal_flow(self):
        if not self.otp_cmd:
            return "SKIP: pass --otp-cmd to read sign-in codes from the file outbox (or your mail relay)"
        a = self.api
        email = f"{self.ref('pat')}@example.com"
        self.consent("pat")
        base = f"/v1/portal/{self.slug}"
        unknown = a.call("POST", f"{base}/login/start", {"identifier": "nobody@nowhere.example"}, anon=True)
        start = a.call("POST", f"{base}/login/start", {"identifier": email}, anon=True)
        check(set(unknown) == set(start), "login start reveals whether an address is known")
        code = None
        for _ in range(20):
            out = subprocess.run(self.otp_cmd, shell=True, capture_output=True, text=True, timeout=30).stdout  # noqa: S602  # nosec B602
            hits = [m for m in re.finditer(r'"to":\s*"([^"]+)".*?code is (\d{6})', out) if m.group(1).lower() == email]
            if hits:
                code = hits[-1].group(2)
                break
            time.sleep(1)
        check(code, "no one-time code found in the outbox output")
        bad = a.call("POST", f"{base}/login/verify", {"challenge_id": start["challenge_id"], "code": "000000"}, anon=True,
                     expect=(401,))
        check(bad is not None, "wrong code accepted")
        sess = a.call("POST", f"{base}/login/verify", {"challenge_id": start["challenge_id"], "code": code}, anon=True)["session"]
        me = a.call("GET", f"{base}/me", token=sess)
        check({c["purpose"]: c["status"] for c in me["consents"]}["marketing_email"] == "granted", "portal shows wrong consent")
        a.call("POST", f"{base}/me/consents/withdraw", {"purposes": ["marketing_email"]}, token=sess)
        check(self.verify("pat", "marketing_email")["reason"] == "withdrawn", "portal withdrawal not effective")
        a.call("POST", f"{base}/me/consents/grant", {"notice_code": "web_signup", "purposes": ["marketing_email"]}, token=sess)
        check(self.verify("pat", "marketing_email")["decision"] == "allow", "portal grant not effective")
        r = a.call("POST", f"{base}/me/requests", {"type": "grievance", "details": {"subject": "Too many emails"}}, token=sess)
        st = a.call("GET", f"{base}/me/requests/{r['request_id']}", token=sess)
        check(st["status"] == "in_progress", "portal grievance not tracked")
        return "signed in with a one-time code, withdrew and re-granted, raised a grievance"

    # 10 -----------------------------------------------------------------------------------------------------------
    def worker_flow(self):
        a = self.api
        aware = datetime.now(UTC) - timedelta(hours=73)
        inc = a.post("/v1/breaches", {"title": "E2E: overdue drill", "detected_at": iso(aware), "aware_at": iso(aware),
                                      "nature": "unauthorised_access", "data_categories": ["contact"], "is_drill": True})
        deadline = time.monotonic() + self.worker_wait
        while time.monotonic() < deadline:
            events = a.get("/v1/audit/events", action="breach.reminder", limit=200)
            if any(e["resource"] == f"breach:{inc['reference_no']}" for e in events):
                return f"worker fired the 72-hour reminders for {inc['reference_no']}"
            time.sleep(5)
        raise Failed(f"the worker did not fire the breach timers within {self.worker_wait}s: is the worker running?")

    # 11 -----------------------------------------------------------------------------------------------------------
    def overview_flow(self):
        a = self.api
        ov = a.get("/v1/compliance/overview")
        laws = {law["regime"]: law for law in ov["laws"]}
        check(set(laws) >= {"dpdp", "gdpr", "ccpa", "cert_in", "it_act_70"}, f"overview misses laws: {sorted(laws)}")
        check(0 <= ov["overall"] <= 100, "overall score out of range")
        check(any(law["failing"] for law in ov["laws"]), "expected at least one gap (some security roles are left empty)")
        dash = a.get("/v1/dashboard")
        check(dash, "activity dashboard empty")
        return f"overall {ov['overall']}%, " + ", ".join(f"{k} {v['score']}%" for k, v in laws.items()) + \
            f"; {len(ov['overdue'])} overdue, {len(ov['upcoming'])} due in 14 days"

    # 12 -----------------------------------------------------------------------------------------------------------
    def audit_flow(self):
        a = self.api
        v = a.get("/v1/audit/verify")
        check(v["valid"], f"audit chain broken at {v.get('broken_at')}")
        export = a.get("/v1/audit/export", include_events="true")
        pdf = a.call("GET", "/v1/audit/export", params={"fmt": "pdf"}, raw=True)
        check(pdf[:4] == b"%PDF", "PDF export is not a PDF")
        detail = f"chain valid over {v['events_checked']} events"
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import tempfile

            import verify_audit_export as vae
        except ImportError:
            return detail + "; install `cryptography` to verify the export independently"
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "bundle.json").write_text(json.dumps(export))
            (Path(d) / "key.pem").write_text(v["public_key_pem"])
            rc = subprocess.run([sys.executable, vae.__file__, str(Path(d) / "bundle.json"), "--pubkey", str(Path(d) / "key.pem")],  # noqa: S603  # nosec B603
                                capture_output=True, text=True, timeout=120)
        check(rc.returncode == 0, f"independent verification failed: {rc.stdout[-400:]}")
        return detail + "; signed export verified independently against the pinned key"


STEPS = [("setup", "setup"), ("consent", "consent_flow"), ("rights", "rights_flow"), ("erasure", "erasure_flow"),
         ("legal hold", "legal_hold_flow"), ("breach", "breach_flow"), ("laws", "laws_flow"), ("security", "security_flow"),
         ("portal", "portal_flow"), ("worker", "worker_flow"), ("overview", "overview_flow"), ("audit", "audit_flow")]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, help="https://your-host (through the proxy, as your apps reach it)")
    ap.add_argument("--api-key", required=True, help="admin API key of a NEW, empty tenant")
    ap.add_argument("--slug", required=True, help="that tenant's slug (for the portal and public URLs)")
    ap.add_argument("--cacert", help="CA or self-signed certificate to trust")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (never against production)")
    ap.add_argument("--otp-cmd", help="shell command that prints the file outbox, to read portal sign-in codes")
    ap.add_argument("--worker-wait", type=int, default=120, help="seconds to wait for the worker (default 120)")
    ap.add_argument("--only", help="comma-separated step names to run after setup")
    ap.add_argument("--report", help="write a JSON report here")
    a = ap.parse_args()
    ctx = None
    if a.base.startswith("https"):
        ctx = ssl.create_default_context(cafile=a.cacert)
        if a.insecure:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    api = Api(a.base, a.api_key, ctx)
    j = Journey(api, a.slug, a.otp_cmd, a.worker_wait)
    only = {s.strip() for s in a.only.split(",")} if a.only else None
    results, t_all = [], time.monotonic()
    for name, method in STEPS:
        if only and name != "setup" and name not in only:
            continue
        t0 = time.monotonic()
        try:
            detail = getattr(j, method)()
            status = "SKIP" if str(detail).startswith("SKIP") else "PASS"
        except Failed as e:
            status, detail = "FAIL", str(e)
        except Exception as e:  # noqa: BLE001 - report and carry on with the next step
            status, detail = "FAIL", f"{type(e).__name__}: {e}\n{traceback.format_exc(limit=3)}"
        took = time.monotonic() - t0
        results.append({"step": name, "status": status, "seconds": round(took, 2), "detail": detail})
        print(f"{status:4}  {name:<11} {took:6.1f}s  {detail}", flush=True)
        if name == "setup" and status == "FAIL":
            break
    failed = sum(r["status"] == "FAIL" for r in results)
    total = time.monotonic() - t_all
    print(f"\n{len(results) - failed}/{len(results)} steps passed in {total:.0f}s, {api.calls} API calls, "
          f"slowest {api.slowest[0] * 1000:.0f} ms ({api.slowest[1]})")
    if a.report:
        Path(a.report).write_text(json.dumps({"base": a.base, "run_id": j.run_id, "started_at": iso(j.now), "results": results,
                                              "api_calls": api.calls, "seconds": round(total, 1)}, indent=2))
    return failed


if __name__ == "__main__":
    sys.exit(main())
