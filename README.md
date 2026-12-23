# DPDP Compliance Platform

A self-hosted platform that gives a Data Fiduciary the controls and evidence the **Digital Personal Data Protection Act, 2023** and **DPDP Rules, 2025** require: consent and notices, rights and grievances, retention and erasure, breach intimation, processor governance, and audit readiness.

| DPO console | Privacy portal for Data Principals |
| --- | --- |
| ![Compliance overview](docs/assets/screenshots/console-compliance-overview.png) | ![Privacy portal](docs/assets/screenshots/portal-choices.png) |

**Documentation: https://dramitsinghindia.github.io/dpdp/** (also readable right here on GitHub in [`docs/`](docs/index.md), and as a PDF from the latest [docs workflow run](https://github.com/dramitsinghindia/dpdp/actions/workflows/docs.yml) under Artifacts).

It runs on PostgreSQL 16 and Python 3.11+, sends no telemetry, and works air-gapped. It ships a web console for the DPO team, a self-service portal for Data Principals, and a vendor attestation portal, all served by the API at `/ui/`.

## What is in it

| Module | Code | What it does |
| --- | --- | --- |
| Consent and notices (Rules 3, 4) | `dpdp/modules/consent.py` | Purposes, versioned and hashed notices in English plus the 22 Eighth Schedule languages, an append-only hash-chained consent ledger, signed receipts, a fail-closed `verify` decision point, one-click withdrawal with halt acknowledgments, and Consent Manager webhooks and digests |
| Identity, children and guardians (Rules 10 to 12) | `dpdp/modules/identity.py` | A tokenisation vault (no raw identifiers anywhere else), age gate, parent and lawful-guardian verification records, minor-mode policy (no tracking, profiling or targeted ads), crypto-shredding on erasure, and age-of-majority transition |
| Rights and grievances (Sections 11 to 14, Rule 14) | `dpdp/modules/rights.py` | Access, correction, updating, erasure, nomination and grievance requests; SLA timers at 50%, 80% and 100% with DPO escalation; grievances capped at 90 days; access report listing processors |
| Retention and erasure (Section 8(7), Rule 8) | `dpdp/modules/lifecycle.py` | Retention policies with statutory overrides, inactivity sweep, a 48-hour pre-erasure notice cancelled by any activity, cascading erasure to systems and processors with receipts, legal holds that restrict and then resume, dry runs, and an erasure journal for backup restores |
| Breach intimation (Section 8(6), Rule 7) | `dpdp/modules/breach.py` | Intake with `aware_at` clock, triage, drafts for principals and the Board with Rule 7 field checks, DPO approval, a 72-hour clock with reminders, extensions that only move on a recorded grant, and a signed evidence pack |
| Processors, inventory and RoPA | `dpdp/modules/registry.py`, `discovery.py` | Processor registry, DPA clause checks, attestation campaigns, risk scores, systems and data assets, lineage graph, generated RoPA, and PII classifiers for Aadhaar (Verhoeff), PAN, GSTIN, mobile, UPI, IFSC, cards and more |
| SDF and audit readiness (Section 10, Rule 13) | `dpdp/modules/governance.py` | DPIA templates and approval gates, an algorithm register, the DPO dashboard, audit log search and chain verification, and a signed annual audit export (JSON or PDF) |
| Security baseline (Rule 6) | `dpdp/core/*`, `migrations/` | Row-level security on every tenant table, append-only triggers and revoked privileges on the ledger and audit log, a per-tenant hash-chained audit log with Ed25519-signed Merkle checkpoints, AES-256-GCM field encryption with per-tenant keys, HMAC-signed webhooks, and scoped API keys |
| Web UI | `web/` (React, built into `dpdp/static/ui`) | `/ui/console`: DPO console (dashboard, rights and grievances, breaches, consent and notices, retention and erasure, data map with lineage and RoPA CSV, processors, governance, API keys, audit export). `/ui/portal/<tenant>`: principal portal in English and Hindi (OTP sign-in, consents, withdraw, requests, guardian verification). `/ui/vendor/<token>`: processor attestation form |
| Principal and vendor portals | `dpdp/modules/portal.py`, `verifiers.py` | Email or SMS OTP sign-in that never reveals whether an account exists (5 per hour, 5 attempts), short-lived signed sessions, guardian verification through DigiLocker, a virtual age token issuer, or a mock in non-production, and single-use attestation links |
| Keys | `dpdp/core/kms.py`, `crypto.py` | Per-tenant data keys wrapped by a key-encryption key in Vault transit, a PKCS#11 HSM, or an environment key. Audit checkpoints are signed by the same provider. `POST /v1/admin/keys/rotate` and `/keys/rewrap` rotate keys without downtime |
| Notifications | `dpdp/core/channels.py` | SMTP email and an HTTP SMS gateway with DLT template ids, retries and dead-lettering. With nothing configured, messages are written to `DPDP_OUTBOX_DIR` so you can test the flows |
| Go-live drills (Gate 1) | `dpdp/modules/breach.py` | `is_drill` incidents run the whole breach workflow without sending anything to principals, the Board or subscribers. `GET /v1/breaches/{id}/drill-report` gives a signed timing report and a pass or fail against the 72-hour window |
| Independent audit verification (Gate 3) | `scripts/verify_audit_export.py` | Export with `GET /v1/audit/export?include_events=true`. The verifier needs only Python and `cryptography`: it checks the bundle signature against a key you pin, recomputes the hash chain, and recomputes and verifies every signed Merkle checkpoint |
| Free-text discovery | `dpdp/modules/discovery.py` | Finds names, postal addresses, health information and bank accounts in tickets, notes and chat logs, alongside the structured identifiers. `POST /v1/inventory/classify-text` returns a redacted copy. Set `DPDP_NER_MODEL` to add a spaCy model's entities |
| Algorithm fairness (Rule 13) | `dpdp/modules/governance.py`, `scripts/fairness_check.py` | Disparate impact (four-fifths rule), demographic parity, equal opportunity and false-positive-rate gaps per protected attribute, stored append-only and attached to the algorithm register. The CLI aggregates predictions locally and sends only counts |
| Annual SDF audit cycle | `dpdp/modules/governance.py` | For Significant Data Fiduciaries the worker keeps a 12-month cycle open, reminds the DPO 60, 30 and 7 days before it is due, drafts the annual DPIA with the period's facts, seals the evidence bundle, and opens the next cycle when the DPO closes this one with the auditor's report |
| SaaS operator controls | `dpdp/modules/platform.py` | `/v1/platform/tenants` provisions tenants, sets plans, per-tenant rate limits and Data Principal quotas, and suspends or reactivates tenants. Suspended tenants cannot authenticate, open the portal or get worker runs. The operator never sees tenant data |
| Other privacy laws | `dpdp/regimes/*.json`, `dpdp/regimes/__init__.py`, `dpdp/modules/privacy.py` | Rule packs for the EU GDPR, UK GDPR (with the Data (Use and Access) Act 2025 stop-the-clock rule) and California CCPA/CPRA next to DPDP. Each pack holds the rights and their deadlines, extensions and acknowledgement times, the legal bases it allows, breach notification duties and a notice checklist, with the date it was last checked against official sources. A tenant turns laws on in the console's Laws page. Requests carry the law they were made under; breaches get one tracked duty per law (GDPR 72 hours to the authority, CCPA 30 days to residents and then 15 days to the Attorney General). CCPA adds "Do Not Sell or Share" and "Limit Sensitive" opt-outs, honours the Global Privacy Control signal, and shows "Opt-out request honoured" in the portal |
| Cyber security in India | `dpdp/regimes/cert_in.json`, `dpdp/regimes/it_act_70.json`, `dpdp/modules/security.py` | CERT-In Directions 2022: a 6-hour CERT-In duty on every incident with the 20 Annexure I incident types, a facts sheet for the report, the point of contact, webhook delivery logs kept at least 180 days, and a daily clock check against NIC and NPL time servers. Protected systems under IT Act section 70 and the 2018 Rules: the register with each Government notification, ISSC members and CISO, authorised personnel with yearly reviews, append-only evidence for every control with what is due next, and an NCIIPC duty on incidents that touch a protected system |
| Worker | `dpdp/worker.py` | Durable timers, inactivity sweeps, overdue receipts, webhook delivery with retries, notification sending, audit checkpoints with WORM export to S3 Object Lock or MinIO, and age of majority |
| Web SDK | `sdk/web/dpdp-consent.js` | A `<dpdp-consent>` element that renders a notice with one unchecked box per optional purpose and passes the decisions to your backend |

## Run it

### Docker Compose (single host)

```bash
cp .env.example .env            # set real passwords, DPDP_MASTER_KEY and DPDP_SIGNING_SEED
docker compose up -d --build    # postgres, migrate, api, worker
docker compose run --rm migrate python scripts/bootstrap.py --slug acme --name "Acme Retail Pvt Ltd" --dpo-email dpo@acme.example
# -> prints the first admin API key
python scripts/e2e_docker.py    # optional: test it end to end in Docker (works on Windows too)
```

Open http://localhost:8000/ui/console and sign in with that key, or with SSO once `DPDP_UI_OIDC_*` is set. The principal portal for the tenant is at http://localhost:8000/ui/portal/acme, and the API reference is at http://localhost:8000/docs.

The image builds the UI in a Node stage. Behind a TLS-inspecting proxy, pass its CA as a build secret: `docker build --secret id=ca,src=/path/to/ca.crt .`

If Docker Hub is unreachable, build with a mirror: `docker build --build-arg BASE_IMAGE=<registry>/python:3.12-slim .`

### Kubernetes

`deploy/helm/dpdp-platform` deploys the API and worker, runs a pre-install migration job, and sets up a TLS 1.3-only ingress. It also adds a default-deny NetworkPolicy that allows egress only to Postgres, DNS and the webhook CIDRs you list. Secrets come from `existingSecret`. Fill that secret from Vault, External Secrets or sealed-secrets.

### Linux servers (Ansible) and air-gapped sites

`deploy/ansible` installs the platform on plain Linux servers: OS hardening, NIC/NPL time sync for CERT-In, Docker, PostgreSQL 16 with a streaming replica, TLS, the production Compose stack (`deploy/compose`), migrations and daily backups. For networks with no internet, each release ships an air-gapped bundle with every image, the playbooks and an offline installer (`scripts/make_airgap_bundle.sh` builds one). Release images are built for Intel and ARM, signed with cosign, and come with an SBOM. See [Linux servers with Ansible](https://dramitsinghindia.github.io/dpdp/operations-guide/ansible/) and [Scaling](https://dramitsinghindia.github.io/dpdp/operations-guide/scaling/).

### Configuration

| Area | Variables |
| --- | --- |
| Database | `DPDP_DATABASE_URL` (app role), `DPDP_OWNER_DSN` and `DPDP_APP_PASSWORD` (migrations) |
| Keys | `DPDP_KMS_PROVIDER` = `env` (`DPDP_MASTER_KEY`, `DPDP_SIGNING_SEED`), `vault` (`VAULT_ADDR`, `VAULT_TOKEN` or `VAULT_TOKEN_FILE`, `VAULT_CACERT`, `DPDP_VAULT_TRANSIT_MOUNT`, `DPDP_VAULT_KEK_KEY`, `DPDP_VAULT_SIGNING_KEY`) or `pkcs11` (`PKCS11_LIB`, `PKCS11_TOKEN`, `PKCS11_PIN`, `PKCS11_KEK_LABEL`, `PKCS11_SIGNING_LABEL`) |
| Staff SSO | `DPDP_OIDC_ISSUER`, `DPDP_OIDC_AUDIENCE`, `DPDP_OIDC_JWKS_URL`, `DPDP_OIDC_REQUIRE_MFA`, `DPDP_OIDC_MFA_ACR`, `DPDP_OIDC_TENANT_CLAIM`, `DPDP_ROLE_SCOPES` (JSON role to scopes) |
| Console sign-in | `DPDP_UI_OIDC_ISSUER`, `DPDP_UI_OIDC_CLIENT_ID`, `DPDP_UI_OIDC_SCOPE`, `DPDP_UI_ALLOW_API_KEY_LOGIN` |
| Email and SMS | `DPDP_SMTP_HOST`, `DPDP_SMTP_PORT`, `DPDP_SMTP_USER`, `DPDP_SMTP_PASSWORD`, `DPDP_SMTP_FROM`, `DPDP_SMTP_STARTTLS`; `DPDP_SMS_URL`, `DPDP_SMS_AUTH_HEADER`, `DPDP_SMS_SENDER_ID`, `DPDP_SMS_BODY_TEMPLATE`, `DPDP_SMS_DLT_TEMPLATES`; `DPDP_OUTBOX_DIR` |
| WORM audit export | `DPDP_WORM_BUCKET`, `DPDP_WORM_ENDPOINT`, `DPDP_WORM_MODE` (`COMPLIANCE` or `GOVERNANCE`), `DPDP_WORM_RETAIN_DAYS`, plus the usual AWS credentials |
| Guardian verification | `DPDP_DIGILOCKER_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URI`, `_AUTHORIZE_URL`, `_TOKEN_URL`, `_USERINFO_URL`, `_DOB_FIELD`; `DPDP_AGE_TOKEN_ISSUER`, `DPDP_AGE_TOKEN_PUBLIC_KEY_PEM` |
| SaaS operator | `DPDP_OPERATOR_TOKEN_SHA256` (hex SHA-256 of the operator token; unset disables the operator API) |
| Discovery | `DPDP_NER_MODEL` (optional spaCy model name for free-text scanning) |
| Monitoring | `DPDP_LOG_FORMAT` (`json` default in production, or `text`), `DPDP_LOG_LEVEL`, `DPDP_METRICS_TOKEN` (bearer token for `/metrics`; unset leaves it open, so keep it off the public ingress) |
| API keys | `DPDP_AUTH_CACHE_SECONDS` (default 15; how long a validated key is cached per process) |
| Housekeeping | `DPDP_OTP_RETENTION_DAYS` (1), `DPDP_SESSION_RETENTION_DAYS` (7), `DPDP_DELIVERY_RETENTION_DAYS` (30), `DPDP_TIMER_RETENTION_DAYS` (90), `DPDP_NOTIFY_RETENTION_DAYS` (400, never below 365) |
| Other | `DPDP_DB_POOL_MAX`, `DPDP_ENV`, `DPDP_PUBLIC_BASE_URL`, `DPDP_ALLOWED_EGRESS_HOSTS`, `DPDP_DSAR_SLA_DAYS`, `DPDP_VERIFY_CACHE_TTL` |

### Other privacy laws (GDPR, UK GDPR, CCPA/CPRA)

Turn laws on in the console (Laws page) or with `PUT /v1/admin/regimes {"regimes": ["dpdp", "gdpr", "ccpa"]}`. The first is the default for new requests; pass `"regime"` on a request to choose another. With only `dpdp` on, nothing behaves differently.

| Law | Rights requests | Breach duties | Extras |
| --- | --- | --- | --- |
| DPDP | `DPDP_DSAR_SLA_DAYS` (default 30), grievances at most 90 days | Board detailed report in 72 hours; principals without delay | Unchanged |
| EU GDPR | 1 month, `extend` once by 2 more months (Art. 12(3)) | Supervisory authority within 72 hours (Art. 33); data subjects without undue delay when risk is high (Art. 34) | Legal bases of Art. 6; objections stop legitimate-interests processing at once |
| UK GDPR | As GDPR, ending on a working day; `await-requester` pauses the clock while you wait for information (Art. 12A, in force 5 Feb 2026) | ICO within 72 hours; data subjects when risk is high | |
| CCPA/CPRA | Know, delete, correct: 45 days, `extend` by 45; acknowledgement in 10 business days. Opt-out and limit: 15 business days | Residents within 30 days (Civ. Code 1798.82, as amended by SB 446 from 1 Jan 2026); Attorney General within 15 days of that when over 500 residents | `opt_out_category` on purposes; `gpc=true` on `/v1/consent/verify` when the browser sent `Sec-GPC: 1`; `/v1/privacy/opt-outs` for status |

Business-day and working-day counts skip weekends. Add public holidays with `DPDP_HOLIDAYS_<LAW>`, for example `DPDP_HOLIDAYS_CCPA=2026-12-25,2027-01-01`. To change a pack without changing code, put a JSON file with the same `code` in `DPDP_REGIME_DIR`. Opt-outs and opt-ins are sent to the `privacy.v1` webhook topic so downstream systems can stop selling or sharing in time.

The packs were checked against official sources on 17 December 2026, and they will go out of date. Have counsel confirm them before you rely on them. The platform still treats anyone under 18 as a child (DPDP), which is stricter than GDPR's 13 to 16 and CCPA's 16.

### CERT-In and protected systems

Turn on `cert_in` and, if the Government has declared any of your systems protected, `it_act_70` on the Laws page. The Cyber security page then shows the people the rules require, every control with its last evidence and next due date, and the protected-system register.

| Pack | What the platform does | What stays with you |
| --- | --- | --- |
| CERT-In Directions, 28 April 2022 | 6-hour duty on each incident, from the time it was noticed; Annexure I incident types; `GET /v1/breaches/{id}/cert-in-report` gathers the facts; point of contact on record; webhook delivery records kept at least 180 days; `DPDP_NTP_CHECK=1` checks the clock daily against `DPDP_NTP_SERVERS` (default `samay1.nic.in`, `samay2.nic.in`, `time.nplindia.org`, as CERT-In's FAQ names them) | Filing the report on CERT-In's current form; keeping 180 days of logs for every other ICT system; the extra 5-year records for data centre, cloud, VPN and virtual asset providers |
| Protected System Rules, 2018 | Register of protected systems with their section 70(1) notification; ISSC chair, IT head, CISO, Financial Advisor and NCIIPC representative; authorised personnel with a yearly review that must decide on every grant; append-only evidence (V/T/R analysis yearly, validation every two years, audits, crisis plan, ISMS, SLAs, C-SOC and NOC); an NCIIPC duty on incidents touching a protected system | Running the ISMS, C-SOC and NOC; NCIIPC's audit and incident response SOPs; sharing logs with NCIIPC |

Periods the rules fix are marked statutory. Where they say "periodically", the pack suggests a yearly cycle; change it with an override pack in `DPDP_REGIME_DIR`. The scope `security:admin` manages these records.

### Demo data

`python scripts/seed_demo.py --platform http://localhost:8000 --api-key <admin key> --customers 40` fills a new, empty tenant with notices, purposes, consents, withdrawals, rights requests, minors awaiting a guardian, processors, a legal hold, an algorithm with fairness tests, a DPIA and a breach drill, so every console and portal screen has something to show. It refuses a tenant that already has purposes.

### API keys

Keys expire (default 365 days, `expires_in_days` when issuing). The console's API keys page, or `GET /v1/admin/api-clients`, shows each key's state and last use. `POST /v1/admin/api-clients/{id}/rotate` issues a replacement and keeps the old key working for a grace period (default 24 hours). `POST .../revoke` stops a key at once, except the last admin key. Callers over their rate limit get 429 with `Retry-After`.

### Monitoring

Every response carries `X-Request-ID` (a valid incoming one is kept), and logs are JSON lines with that id. `GET /metrics` serves Prometheus text: request counts and latency by route, consent decisions by outcome, and compliance gauges per tenant (scores, overdue requests and breach duties, the audit chain). Nothing is sent anywhere; you scrape it. An optional add-on, off by default, bundles Prometheus with alert rules and Grafana with three dashboards (executive, compliance operations, platform health) in Compose (`--profile monitoring`) and Helm (`monitoring.enabled=true`). See [Monitoring](https://dramitsinghindia.github.io/dpdp/operations-guide/monitoring/).

### Housekeeping

The worker deletes expired OTPs, verification sessions, delivered webhooks, fired timers and old notification copies once an hour, using the retention settings above. It never touches the audit log, the consent ledger or the erasure journal.

### After a backup restore

Restoring a backup can bring back people you already erased. Replay the erasure journal to fix that:

```bash
# a connected system (CRM, warehouse) was restored: list who it must erase again
python scripts/replay_erasures.py system --platform https://privacy.example.in --system crm --since 2026-11-01T00:00:00Z
# the platform's own database was restored: keep journal exports off-site, then re-shred from them
python scripts/replay_erasures.py export --platform https://privacy.example.in --since 2026-11-01T00:00:00Z > journal.ndjson
DPDP_OWNER_DSN=... python scripts/replay_erasures.py platform --tenant-slug acme journal.ndjson
```

### Discovery scans

`python scripts/scan.py --help` runs the classifiers against PostgreSQL, MongoDB (`pip install ".[mongo]"`), S3 or MinIO (`".[s3]"`), CSV exports from HR or CRM tools, and JSON REST APIs, and posts the findings to `/v1/inventory/scan-findings` for review.

### Verify an audit export

```bash
curl -H "Authorization: Bearer $AUDITOR_KEY" "https://privacy.example.in/v1/audit/export?include_events=true" > bundle.json
python scripts/verify_audit_export.py bundle.json --pubkey fiduciary-signing-key.pem
```

Get the public key from the Data Fiduciary out of band. Exit code 0 means the signature, hash chain and every checkpoint verify.

### Code checks

CI runs `ruff`, `bandit`, `pytest` against PostgreSQL 16, the TypeScript build, the Docker build and `helm lint`.

### Load test

`python scripts/loadtest.py --base http://localhost:8000 --key <key> --seed --duration 60` seeds consents and hammers `GET /v1/consent/verify`, then prints throughput and p50/p95/p99 latency. It exits non-zero above `--p99-budget-ms`. In a 4-core dev container with 2 workers it sustained about 546 requests a second at p50 56 ms and p99 94 ms (up from 366 at p99 148 ms before key, purpose and consent-state lookups were folded into fewer queries). Consent state itself is never cached, so a withdrawal takes effect on the next check. Measure on your own hardware before setting targets.

### Local development

```bash
pip install -e ".[test]"
export DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp
python scripts/migrate.py && python scripts/bootstrap.py --slug acme --name "Acme" --dpo-email dpo@acme.example
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp uvicorn dpdp.main:app --reload
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp python -m dpdp.worker
DPDP_TEST_OWNER_DSN=postgresql://postgres@localhost/postgres pytest -q
cd web && npm install && npm run dev   # UI on :5173, proxying /v1 to :8000; npm run build writes dpdp/static/ui
```

The tests create a scratch database. They exercise RLS, triggers and grants against real PostgreSQL, not mocks.

## Typical integration

1. **Setup (DPO console or API):** create purposes, publish a notice in all 23 locales, register subscribers (internal apps, processors, Consent Managers), add systems and assets, and set retention policies.
2. **Collect:** render `<dpdp-consent>`. Your backend posts the decisions to `POST /v1/consent` and keeps the signed receipt.
3. **Decide:** before processing, call `GET /v1/consent/verify` (or `POST /v1/consent/verify:batch` for jobs). It returns `deny` when consent is missing or the decision is unavailable.
4. **React:** consume `consent.v1` and `erasure.v1` webhooks. Each one is signed with `X-DPDP-Signature` = HMAC-SHA256(secret, timestamp + "." + body). Acknowledge each halt with `POST /v1/consent/withdrawals/{id}/ack`, and send erasure receipts to `POST /v1/erasure/receipts`.
5. **Report activity:** `POST /v1/principals/activity` resets inactivity clocks and cancels any pending 48-hour erasures.

## API scopes

`consent:write`, `consent:verify`, `consent:admin`, `consent:ack`, `rights:write`, `rights:admin`, `breach:report`, `breach:admin`, `breach:approve` (DPO), `lifecycle:admin`, `erasure:receipt` (processors), `vendor:admin`, `vendor:attest`, `inventory:admin`, `inventory:scan` (connectors), `governance:admin`, `governance:approve`, `audit:read` (auditors), `admin`.

## Design decisions

- **Modular monolith first.** Each module owns a Postgres schema and talks to the others through its functions and the outbox, the same boundaries as the target microservices. You can split it out later without changing any API.
- **Postgres-backed timers and outbox** instead of Temporal and Redpanda, so a small deployment needs only Postgres. The contracts (`core.timers`, `core.outbox`, CloudEvents envelopes) map directly onto those tools when you scale.
- **No server-side consent cache.** `verify` is a primary-key lookup. The response carries `decision_ttl_seconds` so SDKs can cache briefly. A Redis cache can be added later without changing the contract.
- **Two kinds of callers.** Staff sign in through your OIDC provider, and the API rejects tokens without MFA. Roles in the token map to scopes. Services and processors use scoped API keys or mTLS. Data Principals get a 30-minute signed session after OTP.
- **Envelope encryption.** Each tenant has its own data key, stored wrapped. Only the wrapping and signing calls go to Vault or the HSM, so the hot path makes no network calls to the key service.

## What still needs people

- **Translations.** Notice and message templates ship in English and Hindi. The other 21 languages need professional translators. Publishing a notice checks that all 23 are present, or records a DPO waiver.
- **Penetration test and legal review.** Run an independent pen test and have counsel review the notice text, the Third Schedule periods and the Board filing formats before go-live.
- **More laws.** Brazil's LGPD, Canada's PIPEDA, Singapore's PDPA and other US state laws need their own packs. Each one is a JSON file plus tests, not a code change. HIPAA, PCI DSS and sector rules need new features as well as packs.
- **DigiLocker onboarding.** Register as a DigiLocker partner to get client credentials. The mock verifier is refused when `DPDP_ENV=production`.

## Legal note

Rule numbers and timelines follow the DPDP Rules, 2025 as notified on 13 November 2025. Most obligations apply from 13 May 2027. Before you rely on the Third Schedule periods, user thresholds and Board filing formats, check them against the Gazette text and with counsel.
