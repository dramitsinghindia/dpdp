# Scaling

## What scales how

| Part | How it scales | Notes |
| --- | --- | --- |
| API | Add replicas | Stateless. Sessions, rate limits and sign-in codes live in PostgreSQL, so any replica can answer any request |
| Worker | Add replicas | Replicas claim work with `FOR UPDATE SKIP LOCKED`, so two never handle the same timer, delivery or message. Two give you failover; add more only if the backlog panel grows |
| PostgreSQL | A bigger primary, then a pooler, then a read replica | The single source of truth. Row-level security is enforced here, for every tenant |

The platform has no Redis or other cache to run. Everything that must be shared is in PostgreSQL.

## Sizing guide

These are estimates to start from, not benchmark results. Measure your own hardware with `scripts/loadtest.py` (see [Operations](../operations.md#load-test)), then watch the Platform health dashboard and adjust.

| Size | Data principals | Requests per second (peak) | API | Worker | PostgreSQL |
| --- | --- | --- | --- | --- | --- |
| Small | up to 1 million | 50 | 2 replicas × 2 processes, 1 vCPU, 768 MB each | 1 | 4 vCPU, 16 GB, SSD |
| Medium | up to 20 million | 300 | 4 × 2, 1 vCPU each | 2 | 8 vCPU, 32 GB, a streaming replica |
| Large | over 20 million | 1,000 or more | 8 or more, behind PgBouncer | 2 to 4 | 16 vCPU, 64 GB or more, NVMe, a replica, PITR backups |

The consent `verify` call is the hot path: it reads one row by primary key. Most other calls are rare by comparison.

## Database connections

Each API process keeps a pool of up to `DPDP_DB_POOL_MAX` (default 10) connections. Count about `replicas × processes × 10`, plus 10 for each worker. When that nears PostgreSQL's `max_connections`, turn on PgBouncer:

- Compose: `--profile pooler`, with `DPDP_DB_HOST=pgbouncer` and `DPDP_DB_PORT=6432`. Ansible: `dpdp_pooler: true`.
- Use **transaction** pooling. The platform sets the tenant with `set_config(..., true)` inside each transaction, so nothing leaks between clients sharing a server connection.
- PgBouncer 1.21 or later, with `max_prepared_statements` set (the bundled image does this), because the driver prepares statements it uses often.

## Read replicas

The Ansible playbooks set up a streaming replica for failover and for reports. Send heavy read-only work there, such as BI tools, exports or a Grafana PostgreSQL data source, with a role you grant `SELECT` on. Keep the API on the primary: every request checks row-level security and many write audit events.

## Kubernetes

The chart runs 3 API and 2 worker replicas by default, with a PodDisruptionBudget. Add a HorizontalPodAutoscaler on CPU for the API if your load swings. For PostgreSQL use an operator such as CloudNativePG, or Patroni, with synchronous replication if you can't afford to lose a committed transaction.

## Images for Intel and ARM

Release images are built for `linux/amd64` and `linux/arm64` from one tag, so the same version runs on both. Each image is signed with cosign (keyless, by the GitHub release workflow) and carries an SBOM and build provenance. Check one before deploying:

```bash
cosign verify ghcr.io/dramitsinghindia/dpdp:1.5.0 \
  --certificate-identity-regexp 'https://github.com/dramitsinghindia/dpdp/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect ghcr.io/dramitsinghindia/dpdp:1.5.0 --format '{{ json .SBOM }}'
```

The SPDX SBOM is also attached to each GitHub release.
