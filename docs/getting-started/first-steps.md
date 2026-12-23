# First steps

## 1. Create a tenant

![Turning laws on and off on the Laws page](../assets/screenshots/console-laws.png)
*Turning laws on and off on the Laws page.*

![The activity dashboard after loading the demo data](../assets/screenshots/console-activity-dashboard.png)
*The activity dashboard after loading the demo data.*

Each organisation (Data Fiduciary) is a tenant. `scripts/bootstrap.py` creates one and prints its first admin API key. A SaaS operator can also create tenants through the [operator API](../modules/platform.md).

## 2. Load demo data (optional)

```bash
python scripts/seed_demo.py --platform http://localhost:8000 --api-key <admin key> --customers 40
```

This fills a new, empty tenant with notices, purposes, consents and withdrawals, rights requests, minors waiting for a guardian, processors, a legal hold, an algorithm with fairness tests, a DPIA and a breach drill. The script refuses a tenant that already has purposes. Add `--all-laws` to also turn on GDPR, CCPA, CERT-In and IT Act section 70 with sample data for each, so the compliance overview shows a score and gaps for every law.

## 3. Choose the laws that apply

Open **Laws** in the console. DPDP is on by default. Turn on GDPR, UK GDPR or CCPA if you serve people there. Turn on CERT-In (almost every organisation in India) and IT Act section 70 (only if the Government has declared any of your systems protected). See [How packs work](../laws/index.md).

## 4. Set up consent

1. Create purposes (**Consent & notices**). Mark each one as consent-based or as a legitimate use. Other legal bases appear once GDPR or CCPA is on.
2. Publish a notice. It needs English plus the 22 Eighth Schedule languages, or a recorded DPO waiver.
3. Add the `<dpdp-consent>` element from `sdk/web/dpdp-consent.js` to your sign-up page. Your backend posts the decisions to `POST /v1/consent`.
4. Before you process data, call `GET /v1/consent/verify`. See the [integration guide](../api/integration.md).

## 5. Map your data

Add systems and data assets (**Data map & RoPA**), link them to purposes and processors, and run `scripts/scan.py` to find personal data you did not know about. Erasure and access requests use this map to know where to act.

## 6. Connect your systems

Register each internal app and processor as a subscriber, with the topics it needs. Implement the [webhooks](../api/webhooks.md): stop processing on `consent.withdrawn`, erase on `erasure.requested`, and send receipts back.

## 7. Rehearse

Run a breach drill (**Breaches**, tick "This is a drill"). The drill report shows whether you would have met the 72-hour deadline. Also do a restore test with the [erasure replay](../operations.md#after-a-backup-restore).
