# DPDP Compliance Platform

A self-hosted platform that gives a Data Fiduciary the controls and evidence the **Digital Personal Data Protection Act, 2023** and **DPDP Rules, 2025** require: consent and notices, rights and grievances, retention and erasure, breach intimation, processor governance, and audit readiness.

This is the Phase 1 MVP from the reference architecture. It runs on PostgreSQL 16 and Python 3.11+, sends no telemetry, and works air-gapped.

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
| Worker | `dpdp/worker.py` | Durable timers, inactivity sweeps, overdue receipts, webhook delivery with retries, audit checkpoints and age of majority |
| Web SDK | `sdk/web/dpdp-consent.js` | A `<dpdp-consent>` element that renders a notice with one unchecked box per optional purpose and passes the decisions to your backend |

## Run it

### Docker Compose (single host)

```bash
cp .env.example .env            # set real passwords, DPDP_MASTER_KEY and DPDP_SIGNING_SEED
docker compose up -d --build    # postgres, migrate, api, worker
docker compose run --rm -e DPDP_OWNER_DSN=postgresql://postgres:$POSTGRES_PASSWORD@postgres/dpdp migrate \
  python scripts/bootstrap.py --slug acme --name "Acme Retail Pvt Ltd" --dpo-email dpo@acme.example
# -> prints the first admin API key; open http://localhost:8000/docs
```

If Docker Hub is unreachable, build with a mirror: `docker build --build-arg BASE_IMAGE=<registry>/python:3.12-slim .`

### Kubernetes

`deploy/helm/dpdp-platform` deploys the API and worker, runs a pre-install migration job, and sets up a TLS 1.3-only ingress. It also adds a default-deny NetworkPolicy that allows egress only to Postgres, DNS and the webhook CIDRs you list. Secrets come from `existingSecret`. Fill that secret from Vault, External Secrets or sealed-secrets.

### Local development

```bash
pip install -e ".[test]"
export DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp
python scripts/migrate.py && python scripts/bootstrap.py --slug acme --name "Acme" --dpo-email dpo@acme.example
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp uvicorn dpdp.main:app --reload
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp python -m dpdp.worker
DPDP_TEST_OWNER_DSN=postgresql://postgres@localhost/postgres pytest -q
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

## Design decisions in this MVP

- **Modular monolith first.** Each module owns a Postgres schema and talks to the others through its functions and the outbox, the same boundaries as the target microservices. You can split it out later without changing any API.
- **Postgres-backed timers and outbox** instead of Temporal and Redpanda, so a small deployment needs only Postgres. The contracts (`core.timers`, `core.outbox`, CloudEvents envelopes) map directly onto those tools when you scale.
- **No server-side consent cache.** `verify` is a primary-key lookup. The response carries `decision_ttl_seconds` so SDKs can cache briefly. A Redis cache can be added later without changing the contract.
- **API keys inside, OIDC at the edge.** In production, put Envoy with OPA or your SSO gateway in front for workforce users with MFA. Services authenticate with scoped API keys or mTLS.
- **Keys.** `DPDP_MASTER_KEY` (KEK) and `DPDP_SIGNING_SEED` are environment secrets here. In production, swap `dpdp/core/crypto.py::_kek` and the signing functions for Vault transit or a PKCS#11 HSM.

## Not built yet (Phase 2 and 3)

- A DPO web console and a Data Principal self-service portal. The APIs exist, and the OpenAPI spec is at `/docs`.
- OTP or SSO authentication for principals directly. Today your app authenticates the principal and calls the rights APIs for them.
- Discovery connectors beyond PostgreSQL (`discovery.scan_postgres`). Connectors for MongoDB, S3 and SaaS tools still need to be written.
- WORM export of audit checkpoints to MinIO Object Lock, and OpenSearch indexing.
- Real channel adapters (SMTP, SMS gateway) that drain `notify.messages`.
- Professionally reviewed translations of the 22 locales. The templates ship with English and Hindi examples.
- A DigiLocker or virtual-token verifier plugin. The verification API records the outcome and an evidence reference.

## Legal note

Rule numbers and timelines follow the DPDP Rules, 2025 as notified on 13 November 2025. Most obligations apply from 13 May 2027. Before you rely on the Third Schedule periods, user thresholds and Board filing formats, check them against the Gazette text and with counsel.
