# SaaS operator

Code: `dpdp/modules/platform.py`. For running the platform for many organisations.

Set `DPDP_OPERATOR_TOKEN_SHA256` to the SHA-256 of a long random token, then call `/v1/platform/tenants` with `Authorization: Bearer <token>`:

- `POST` creates a tenant and returns its first admin key.
- `GET` lists tenants with status, plan and limits.
- `PATCH /{tenant_id}` sets the plan, the per-minute rate limit and the principal quota, or suspends and reactivates the tenant.

A suspended tenant cannot authenticate, open its portal or get worker runs. The operator sees tenant metadata only, never tenant data: row-level security still applies.
