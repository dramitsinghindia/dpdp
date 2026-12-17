# Operations

## Processes

| Process | Command | Scale |
| --- | --- | --- |
| API | `uvicorn dpdp.main:app --workers N` | Stateless; run several behind the ingress |
| Worker | `python -m dpdp.worker --interval 30` | Run two or more; they lock rows with `SKIP LOCKED` |
| Migrations | `python scripts/migrate.py` | Once per release, before the new API starts (the Helm chart does this) |

`GET /healthz` checks the database.

## Monitoring

- **Logs** are JSON lines in production (`DPDP_LOG_FORMAT`), each with the request id. Requests that fail with 5xx or take over a second are logged.
- **Metrics** at `GET /metrics` in Prometheus format: requests and latency by route, consent decisions by outcome, and compliance gauges per tenant (scores, overdue requests and breach duties, the audit chain). Protect it with `DPDP_METRICS_TOKEN` and keep it off the public ingress (the production proxy blocks it). Nothing is pushed anywhere. Ready-made Grafana dashboards and alert rules are in [Monitoring](operations-guide/monitoring.md).
- **Dashboard** in the console: overdue requests, breach clocks, dead webhooks and unacknowledged withdrawals. The Cyber security page shows controls that are due.

## Upgrades

1. Back up the database.
2. Run the migrations (`scripts/migrate.py`). They are plain SQL, applied in order and recorded in `public.schema_migrations`.
3. Roll out the new API and worker image.

## Backups

The Ansible playbooks set up a daily dump (see [Linux servers with Ansible](operations-guide/ansible.md#backups-and-restore)). Otherwise use your normal PostgreSQL backups (for example pgBackRest with PITR). Also keep the key-encryption keys in Vault or the HSM backed up: without them the data keys cannot be unwrapped.

## After a backup restore

Restoring a backup can bring back people who were erased after it was taken. Replay the erasure journal:

```bash
# a connected system (CRM, warehouse) was restored: list who it must erase again
python scripts/replay_erasures.py system --platform https://privacy.example.in --system crm --since 2026-11-01T00:00:00Z
# the platform's own database was restored: keep journal exports off-site, then re-shred from them
python scripts/replay_erasures.py export --platform https://privacy.example.in --since 2026-11-01T00:00:00Z > journal.ndjson
DPDP_OWNER_DSN=... python scripts/replay_erasures.py platform --tenant-slug acme journal.ndjson
```

Export the journal regularly and store it outside the database's backup set.

## Housekeeping

The worker deletes short-lived rows once an hour: expired one-time codes, verification sessions, delivered webhooks, fired timers and old copies of notices (retention settings in [Configuration](configuration.md#monitoring-and-housekeeping)). It never touches the audit log, the consent ledger, the erasure journal, breach records or rights requests.

## Keys

- `POST /v1/admin/keys/rotate` gives a tenant a new data key; old data stays readable.
- After rotating the key-encryption key in Vault or the HSM, `POST /v1/admin/keys/rewrap` re-wraps every data key under the new version.
- API keys: rotate with a grace period from the console or `POST /v1/admin/api-clients/{id}/rotate`.

## Load test

```bash
python scripts/loadtest.py --base http://localhost:8000 --key <key> --seed --duration 60
```

It seeds consents and calls `verify`, then prints throughput and p50/p95/p99 latency, and exits non-zero above `--p99-budget-ms`. In a 4-core container with 2 API workers it reached about 546 requests a second with p99 of 94 ms. Measure on your own hardware.

## Drills

Before go-live and then regularly:

- a **breach drill** (`is_drill`), checking the drill report's timing;
- a **restore drill**, including the erasure replay;
- an **audit export** verified offline with `scripts/verify_audit_export.py`.
