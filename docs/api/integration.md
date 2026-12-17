# Integration guide

## 1. Set up

Create purposes and publish a notice (console or API). Register a **subscriber** for each internal app, processor and Consent Manager (`POST /v1/admin/subscribers`) with the topics it needs and a webhook URL, or leave the URL empty to pull deliveries from `/v1/admin/deliveries`. Add the hosts to `DPDP_ALLOWED_EGRESS_HOSTS`.

## 2. Collect consent

Load `sdk/web/dpdp-consent.js` and render:

```html
<script src="/static/dpdp-consent.js"></script>
<dpdp-consent base="https://privacy.example.in" tenant="acme" notice="web_signup" locale="hi-IN"></dpdp-consent>
<script>
  document.querySelector("dpdp-consent").addEventListener("dpdp-consent",
    (e) => fetch("/my-backend/consent", {method: "POST", body: JSON.stringify(e.detail)}));
</script>
```

It shows the notice with one unticked box per optional purpose, makes no third-party requests and sets no cookies. Your backend, which holds the API key, sends the decisions:

```http
POST /v1/consent
Authorization: Bearer <consent:write key>

{"principal_ref": "cust_42",
 "notice": {"code": "web_signup", "version": 3, "content_hash": "…"},
 "locale": "hi-IN", "captured_via": "web_sdk", "occurred_at": "2026-12-17T10:42:07Z",
 "decisions": [{"purpose": "order_fulfilment", "status": "granted"}, {"purpose": "marketing_email", "status": "denied"}],
 "contact": {"email": "asha@example.com"},
 "evidence": {"ip": "203.0.113.24", "user_agent": "…"}}
```

Keep the signed receipt it returns.

## 3. Check before you process

```http
GET /v1/consent/verify?principal_ref=cust_42&purpose=marketing_email
```

Process only on `"decision": "allow"`. You may cache an answer for `decision_ttl_seconds`. For batch jobs use `POST /v1/consent/verify:batch`. For sites that serve Californians, forward the browser's Global Privacy Control signal as `gpc=true`.

## 4. React to events

- On `consent.withdrawn`: stop the processing, then `POST /v1/consent/withdrawals/{artifact_id}/ack`.
- On `erasure.requested`: erase (or anonymise) as asked, then `POST /v1/erasure/receipts`.
- On `privacy.opt_out`: stop selling or sharing by `comply_by`.

## 5. Report activity

`POST /v1/principals/activity` whenever someone uses the service, so inactivity erasure does not remove an active user.

## 6. Let people exercise rights

Link to the portal (`/ui/portal/<tenant>`) or submit requests from your own app with `POST /v1/rights/requests` after you have authenticated the person through the channel you collected their data on.
