# Architecture

## Shape

A **modular monolith**: one FastAPI application and one worker, sharing a PostgreSQL 16 database. Each module owns a schema and talks to the others through its functions and the outbox, along the same lines you would cut if you later split it into services.

```mermaid
flowchart LR
  subgraph Clients
    A[Your apps and backends] -->|API keys| API
    S[Staff browsers] -->|OIDC + MFA| API
    P[Data Principals] -->|OTP session| API
    V[Processors] -->|single-use links, keys| API
  end
  API[FastAPI: /v1 and /ui] --> DB[(PostgreSQL 16<br/>RLS on every tenant table)]
  W[Worker] --> DB
  W -->|signed webhooks| H[Subscribers: apps, processors, Consent Managers]
  W -->|SMTP / SMS / outbox dir| N[Principals]
  W -->|checkpoints| WORM[(S3 / MinIO Object Lock)]
  API --> K[Vault transit or PKCS#11 HSM]
  W --> K
```

## Code layout

| Path | Contents |
| --- | --- |
| `dpdp/main.py` | App, middleware (request ids, metrics), routers, `/ui` static serving |
| `dpdp/core/` | Database access, auth, audit chain, crypto and KMS, events and timers, outbound HTTP rules, notifications, housekeeping, observability, WORM export |
| `dpdp/modules/` | One file per module: `consent`, `identity`, `rights`, `lifecycle`, `breach`, `registry`, `discovery`, `governance`, `portal`, `verifiers`, `privacy`, `security`, `platform`, `admin` |
| `dpdp/regimes/` | The law packs (JSON) and the engine that reads them |
| `dpdp/worker.py` | Timers, sweeps, deliveries, notifications, checkpoints, housekeeping, NTP checks |
| `migrations/` | Plain SQL, applied in order by `scripts/migrate.py` |
| `web/` | React console and portals, built into `dpdp/static/ui` |
| `sdk/web/` | The `<dpdp-consent>` element |
| `scripts/` | Bootstrap, migrations, discovery scans, demo data, load test, offline audit verifier, fairness CLI, erasure replay, docs generator |

## Multi-tenancy

Every tenant table has `FORCE ROW LEVEL SECURITY` with the policy `tenant_id = core.current_tenant()`. Each transaction sets `app.tenant_id` first (`db.tx(tenant_id, actor)`), so a query that forgets its `WHERE tenant_id` still cannot see another tenant. Lookups that must happen before the tenant is known (API key authentication, a portal slug, a vendor link) go through small `SECURITY DEFINER` functions that return only the matching row.

## Evidence that cannot be quietly changed

- **Audit log**: per tenant, gapless and hash-chained. Each row's hash covers the previous one. The worker signs Merkle checkpoints with Ed25519 every hour and can copy them to WORM storage.
- **Consent ledger**: append-only and chained the same way. `consent_state` holds the current answer per purpose and is updated in the same transaction as each ledger row.
- **Erasure journal, fairness tests and security evidence**: append-only. The app role has no `UPDATE` or `DELETE` privilege on them, and the audit log, ledger and security evidence also have triggers that refuse changes.

## Time-based work

Deadlines are rows in `core.timers` (durable, per tenant), not in-memory schedules: SLA warnings, the 72-hour breach reminders, per-law breach duties, 48-hour pre-erasure notices, the age-of-majority lapse and SDF audit reminders. The worker fires due timers inside a savepoint each, so one bad timer cannot block the rest.

## Events

Modules write CloudEvents envelopes to `core.outbox` in the same transaction as the change. The worker delivers them to each subscriber of the topic, signed, with retries. See [Webhooks and events](api/webhooks.md).

## Keys

Each tenant has its own AES-256-GCM data key, stored wrapped by a key-encryption key in Vault transit, a PKCS#11 HSM or (development only) an environment key. Only wrapping, unwrapping and signing go to the key service, so the request path makes no network calls to it. Erasure of a principal destroys their field keys (crypto-shredding).

## The law engine

`dpdp/regimes/__init__.py` loads every pack, validates it and answers questions such as "when is this request due", "which legal bases are allowed", and "which breach duties apply". Modules ask the engine instead of hard-coding numbers. See [How packs work](laws/index.md).
