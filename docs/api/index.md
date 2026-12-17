# Using the API

Base path `/v1`. JSON in and out. A running server serves an interactive reference at `/docs` and the schema at `/openapi.json`; the same schema is in [openapi.json](openapi.json) and listed in the [endpoint reference](endpoints.md).

## Authentication

| Caller | How |
| --- | --- |
| Your services and processors | `Authorization: Bearer <api key>`. Keys are scoped, expire (365 days by default) and can be rotated with a grace period |
| Staff | `Authorization: Bearer <OIDC access token>` from your identity provider, with MFA. Roles in the token map to scopes |
| Data Principals | A 30-minute session token from the portal's OTP sign-in |
| SaaS operator | The operator token, only on `/v1/platform/*` |

## Scopes

| Scope | For |
| --- | --- |
| `consent:write`, `consent:verify`, `consent:admin`, `consent:ack` | Recording consent, checking it, managing purposes and notices, acknowledging withdrawals |
| `rights:write`, `rights:admin` | Submitting requests, working them |
| `breach:report`, `breach:admin`, `breach:approve` | Reporting, running and approving (DPO) breach work |
| `lifecycle:admin`, `erasure:receipt` | Retention and erasure; processors confirming erasure |
| `vendor:admin`, `vendor:attest` | Processor management; processor attestations |
| `inventory:admin`, `inventory:scan` | Data map; discovery connectors |
| `governance:admin`, `governance:approve` | DPIAs, algorithms, SDF |
| `security:admin` | CERT-In and protected-system records |
| `audit:read` | Read-only access for auditors |
| `admin` | Everything, including API keys, subscribers and laws |

## Errors

Errors are `application/problem+json`:

```json
{"type": "https://dpdp.local/problems/right_not_in_regime", "title": "right_not_in_regime", "status": 422,
 "detail": "portability is not a right under dpdp; supported: access, correction, ..."}
```

Use `title` as a stable error code. Rate-limited calls get `429` with `Retry-After`.

## Request ids and limits

Send `X-Request-ID` (8 to 64 characters of letters, digits, `.`, `_`, `-`) to trace a call; otherwise one is generated. It comes back on every response and appears in the logs. Each tenant has a per-minute rate limit set by the operator.
