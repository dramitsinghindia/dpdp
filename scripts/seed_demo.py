#!/usr/bin/env python3
"""Load realistic demo data into a tenant so every console and portal screen has something to show.

    python scripts/seed_demo.py --platform http://localhost:8000 --api-key <admin key of a NEW, empty tenant>

Creates purposes, a notice in all 23 languages (English text, marked as demo translations), systems, data assets,
a processor, 40 customers with consents (some withdrawn, two children with a verified guardian pending), rights
requests, a legal hold, an algorithm with fairness tests, a DPIA, and a breach DRILL taken to the 72-hour report.
With --all-laws it also turns on GDPR, CCPA, CERT-In and IT Act s.70 and adds data for each: purposes on contract,
legitimate interests and CCPA notice, a GDPR portability request with an extension, CCPA opt-outs from the Global
Privacy Control signal, a CERT-In point of contact, a protected system with authorised personnel and activities,
and a cyber incident on it. Some security roles are left empty on purpose, so the compliance overview shows gaps.

Only use it on a demo or test tenant: everything it creates is fictitious.
"""
from __future__ import annotations

import argparse
import random
import sys
from datetime import UTC, datetime, timedelta

LOCALES = ["en-IN", "as-IN", "bn-IN", "brx-IN", "doi-IN", "gu-IN", "hi-IN", "kn-IN", "ks-IN", "kok-IN", "mai-IN", "ml-IN",
           "mni-IN", "mr-IN", "ne-IN", "or-IN", "pa-IN", "sa-IN", "sat-IN", "sd-IN", "ta-IN", "te-IN", "ur-IN"]
FIRST = ["Aarav", "Diya", "Ishaan", "Kavya", "Rohan", "Ananya", "Vihaan", "Meera", "Arjun", "Sara", "Kabir", "Nisha",
         "Aditya", "Pooja", "Rahul", "Lakshmi", "Farhan", "Gurpreet", "Tenzin", "Joseph"]
LAST = ["Sharma", "Iyer", "Khan", "Das", "Reddy", "Patel", "Singh", "Nair", "Banerjee", "Fernandes"]


class Client:
    def __init__(self, base: str, key: str, http=None):
        import httpx
        self.c = http or httpx.Client(base_url=base, timeout=60)
        self.h = {"Authorization": f"Bearer {key}"}

    def post(self, url, body=None, ok=(200, 201, 202)):
        r = self.c.post(url, json=body, headers=self.h)
        if r.status_code not in ok:
            raise SystemExit(f"POST {url} -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def put(self, url, body=None):
        r = self.c.put(url, json=body, headers=self.h)
        if r.status_code != 200:
            raise SystemExit(f"PUT {url} -> {r.status_code}: {r.text[:300]}")
        return r.json()

    def get(self, url, **params):
        r = self.c.get(url, params=params, headers=self.h)
        r.raise_for_status()
        return r.json()


def seed(api: Client, customers: int = 40, rnd: random.Random | None = None) -> dict:
    rnd = rnd or random.Random(7)  # noqa: S311  # nosec B311 - deterministic demo data, not crypto
    customers = max(customers, 35)  # the scenarios below use customers 0-34
    now = datetime.now(UTC)
    if api.get("/v1/purposes"):
        raise SystemExit("this tenant already has purposes; seed a new, empty demo tenant")
    purposes = [
        dict(code="order_fulfilment", title="Deliver your orders", data_categories=["contact", "address"], is_essential=True),
        dict(code="marketing_email", title="Offers by email", data_categories=["contact"]),
        dict(code="marketing_sms", title="Offers by SMS", data_categories=["contact"]),
        dict(code="personalised_ads", title="Personalised ads", data_categories=["behavioural"], tags=["profiling", "targeted_ads"]),
        dict(code="fraud_prevention", title="Fraud prevention", lawful_basis="legitimate_use",
             legitimate_use_clause="s.7(i) compliance with law", data_categories=["transaction"]),
    ]
    for p in purposes:
        api.post("/v1/purposes", p)
    item = {"title": "{t}", "description": "We use {d} only for this purpose and keep it no longer than needed.",
            "data_items": ["name", "mobile", "email"], "services_enabled": "{t}",
            "withdraw_url": "https://demo.example/privacy", "rights_url": "https://demo.example/privacy/rights"}
    items = [{"purpose": p["code"], "locale": loc,
              "body": {k: (v.format(t=p["title"], d=", ".join(p["data_categories"])) if isinstance(v, str) else v)
                       for k, v in item.items()},
              "translator_attestation": {"translator": "DEMO - machine placeholder", "reviewed": False}}
             for p in purposes if p.get("lawful_basis", "consent") == "consent" for loc in LOCALES]
    api.post("/v1/notices", {"notice_code": "web_signup", "items": items})
    content_hash = api.post("/v1/notices/web_signup/versions/1/publish", {})["content_hash"]

    api.post("/v1/admin/subscribers", {"code": "crm-app", "kind": "internal_app", "topics": ["consent.v1", "erasure.v1"]})
    api.post("/v1/admin/subscribers", {"code": "mailer-hook", "kind": "processor", "topics": ["consent.v1", "erasure.v1"]})
    api.post("/v1/processors", {"code": "mailer-co", "legal_name": "Mailer Co Pvt Ltd", "subscriber_code": "mailer-hook",
                                "processing_locations": ["IN"]})
    api.post("/v1/inventory/systems", {"code": "crm-db", "kind": "postgres", "owner_team": "crm", "subscriber_code": "crm-app"})
    api.post("/v1/inventory/systems", {"code": "billing", "kind": "postgres", "owner_team": "finance"})
    api.post("/v1/inventory/systems", {"code": "support-desk", "kind": "saas", "owner_team": "support", "hosting": "cloud_in"})
    for a in [dict(system_code="crm-db", locator="public.customers.email", data_category="contact",
                   purposes=["marketing_email", "order_fulfilment"], shared_with_processors=["mailer-co"]),
              dict(system_code="crm-db", locator="public.customers.mobile", data_category="contact",
                   purposes=["marketing_sms", "order_fulfilment"]),
              dict(system_code="billing", locator="public.invoices", data_category="invoices", purposes=["order_fulfilment"]),
              dict(system_code="support-desk", locator="tickets.body", data_category="contact", purposes=["order_fulfilment"])]:
        api.post("/v1/inventory/assets", a)
    api.post("/v1/retention-policies", {"code": "gst-invoices", "data_categories": ["invoices"], "basis": "statutory",
                                        "duration": "P8Y", "action": "erase",
                                        "statutory_overrides": [{"law": "CGST Act s.36", "categories": ["invoices"], "retain": "P8Y"}]})

    refs = []
    for i in range(customers):
        name = f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
        ref = f"cust_{1000 + i}"
        refs.append(ref)
        decisions = [{"purpose": "order_fulfilment", "status": "granted"}] + [
            {"purpose": p, "status": "granted" if rnd.random() < 0.6 else "denied"}
            for p in ("marketing_email", "marketing_sms", "personalised_ads")]
        body = {"principal_ref": ref, "notice": {"code": "web_signup", "version": 1, "content_hash": content_hash},
                "locale": rnd.choice(["en-IN", "en-IN", "hi-IN", "ta-IN", "bn-IN"]),
                "occurred_at": (now - timedelta(days=rnd.randint(1, 300))).isoformat(), "decisions": decisions,
                "contact": {"email": f"{name.split()[0].lower()}.{i}@example.com", "mobile": f"98{rnd.randint(10000000, 99999999)}"},
                "evidence": {"ui_action": "checkbox", "demo": True}}
        if i < 2:  # two children: tracking purposes are refused, guardian consent pending
            body["age_assertion"] = {"declared_dob": f"{now.year - 12}-06-01", "method": "self_declared"}
            body["decisions"] = [{"purpose": "order_fulfilment", "status": "granted"}]
        api.post("/v1/consent", body)
    for ref in refs[5:9]:
        api.post("/v1/consent/withdraw", {"principal_ref": ref, "purposes": ["marketing_email"]})
    for ref, t in [(refs[10], "access"), (refs[11], "correction"), (refs[12], "grievance"), (refs[13], "erasure")]:
        details = {"fields": {"address": "New address, Pune 411001"}} if t == "correction" else (
            {"text": "I keep getting SMS after opting out."} if t == "grievance" else {})
        api.post("/v1/rights/requests", {"principal_ref": ref, "type": t, "details": details})
    api.post("/v1/legal-holds", {"reference": "CS-221/2027", "reason": "Consumer court case", "principal_ref": refs[20]})

    api.post("/v1/algorithms", {"name": "credit-limit-v3", "inputs": ["income", "repayment_history"], "owner": "risk-team"})
    api.post("/v1/algorithms/credit-limit-v3/fairness-tests", {
        "dataset_ref": "demo-holdout", "protected_attribute": "gender", "groups": {
            "female": {"n": 500, "predicted_positive": 240, "actual_positive": 260, "true_positive": 220, "false_positive": 20},
            "male": {"n": 500, "predicted_positive": 250, "actual_positive": 270, "true_positive": 228, "false_positive": 22}}})
    api.post("/v1/algorithms/credit-limit-v3/fairness-tests", {
        "dataset_ref": "demo-holdout", "protected_attribute": "age_band", "groups": {
            "under_25": {"n": 200, "predicted_positive": 40}, "25_plus": {"n": 800, "predicted_positive": 400}}})
    api.post("/v1/dpias", {"title": "Personalised ads", "template": "new_purpose", "purposes": ["personalised_ads"],
                           "answers": {"purpose_description": "Ads based on browsing", "lawful_basis": "consent"}})

    aware = now - timedelta(hours=30)
    inc = api.post("/v1/breaches", {"title": "DRILL: CRM export emailed to wrong vendor", "detected_at": aware.isoformat(),
                                    "aware_at": aware.isoformat(), "nature": "unauthorised_disclosure",
                                    "data_categories": ["contact"], "affected_principals_est": 3, "is_drill": True,
                                    "locations": ["Mumbai"], "description": "Demo drill"})
    api.post(f"/v1/breaches/{inc['incident_id']}/affected", {"principal_refs": refs[30:33], "data_categories": ["contact"]})
    api.post(f"/v1/breaches/{inc['incident_id']}/intimations", {"recipient": "principals", "facts": {
        "description": "A file with your email address was sent to the wrong vendor, who deleted it.",
        "consequences": "Possible unwanted emails", "mitigation": "The vendor confirmed deletion in writing",
        "safety_steps": "Ignore emails asking for passwords or OTPs"}})
    return {"purposes": len(purposes), "customers": customers, "notice_locales": len(LOCALES),
            "breach_drill": inc["reference_no"], "content_hash": content_hash}


def seed_all_laws(api: Client, base: dict) -> dict:
    """Run after seed(): adds GDPR, CCPA, CERT-In and IT Act s.70 data on top of the DPDP demo."""
    now = datetime.now(UTC)
    api.put("/v1/admin/regimes", {"regimes": ["dpdp", "gdpr", "ccpa", "cert_in", "it_act_70"]})
    for p in [dict(code="eu_invoicing", title="Invoicing EU customers", lawful_basis="contract", data_categories=["contact", "invoices"]),
              dict(code="eu_product_analytics", title="Product analytics", lawful_basis="legitimate_interests",
                   basis_note="Improving the checkout; balanced against users' expectations in the DPIA", data_categories=["usage"]),
              dict(code="ca_ad_partners", title="Sharing with ad partners", lawful_basis="notice", opt_out_category="share",
                   data_categories=["behavioural"]),
              dict(code="ca_precise_geo", title="Store finder", lawful_basis="notice", opt_out_category="sensitive",
                   data_categories=["location"])]:
        api.post("/v1/purposes", p)
    refs = [f"cust_{1000 + i}" for i in range(base["customers"])]

    # GDPR: a portability request extended by two months (Art 12(3)), and an access request
    port = api.post("/v1/rights/requests", {"principal_ref": refs[21], "type": "portability", "regime": "gdpr"})
    api.post(f"/v1/rights/requests/{port['request_id']}/extend", {"reason": "Records spread across three archived systems"})
    api.post("/v1/rights/requests", {"principal_ref": refs[22], "type": "access", "regime": "gdpr"})

    # CCPA: browsers sending Global Privacy Control are opted out of sharing on the first check, plus explicit requests
    for ref in refs[23:27]:
        api.get("/v1/consent/verify", principal_ref=ref, purpose="ca_ad_partners", gpc="true")
    api.post("/v1/privacy/opt-outs", {"principal_ref": refs[27], "kind": "sale_share"})
    api.post("/v1/rights/requests", {"principal_ref": refs[28], "type": "access", "regime": "ccpa"})
    api.post("/v1/rights/requests", {"principal_ref": refs[29], "type": "limit_sensitive", "regime": "ccpa"})

    # CERT-In: point of contact. IT Act s.70: a protected system, its people and activities; two ISSC roles left empty
    api.post("/v1/security/contacts", {"role": "cert_in_poc", "name": "R. Iyer", "designation": "CISO",
                                       "email": "soc@demo.example", "phone": "+91 22 4000 0000"})
    for role, name in [("issc_chair", "M. Kulkarni"), ("ciso", "R. Iyer"), ("it_head", "S. Menon")]:
        api.post("/v1/security/contacts", {"role": role, "name": name})
    api.post("/v1/security/protected-systems", {"code": "core-banking", "name": "Core banking",
                                                "notification_ref": "S.O. 1234(E) (demo)", "sector": "BFSI"})
    for person, role, level in [("A. Rao", "DBA", "administrator"), ("B. Shah", "Vendor engineer", "remote support"),
                                ("C. D'Souza", "Operations", "read only")]:
        api.post("/v1/security/protected-systems/core-banking/personnel", {"person": person, "role": role, "access_level": level})
    for activity, days, system in [("isms_review", 60, None), ("issc_meeting", 100, None), ("vtr_analysis", 200, "core-banking"),
                                   ("validation_assessment", 800, "core-banking"), ("log_retention_check", 20, None)]:
        api.post("/v1/security/activities", {"activity": activity, "system_code": system,
                                             "performed_at": (now - timedelta(days=days)).isoformat(),
                                             "summary": f"Demo record: {activity.replace('_', ' ')}"})
    aware = now - timedelta(hours=2)
    inc = api.post("/v1/breaches", {"title": "Ransomware on a branch file server", "detected_at": aware.isoformat(),
                                    "aware_at": aware.isoformat(), "nature": "unavailability", "data_categories": ["contact"],
                                    "cyber_category": "Malicious code attacks (virus, worm, trojan, bots, spyware, ransomware, cryptominers)",
                                    "protected_systems": ["core-banking"], "affected_principals_est": 120,
                                    "description": "Demo incident"})
    return {**base, "regimes": 5, "cyber_incident": inc["reference_no"],
            "obligations": sorted({o["regime"] for o in inc["obligations"]})}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--platform", default="http://localhost:8000")
    ap.add_argument("--api-key", required=True)
    ap.add_argument("--customers", type=int, default=40)
    ap.add_argument("--all-laws", action="store_true", help="also enable GDPR, CCPA, CERT-In and IT Act s.70 with demo data")
    a = ap.parse_args()
    api = Client(a.platform, a.api_key)
    out = seed(api, a.customers)
    print(seed_all_laws(api, out) if a.all_laws else out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
