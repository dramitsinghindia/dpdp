# Configuration

All settings are environment variables, read once at start-up. In Kubernetes, put the non-secret ones under `config:` in the Helm values and the secret ones in `existingSecret`.

## Core

| Variable | Default | Meaning |
| --- | --- | --- |
| `DPDP_ENV` | `dev` | `production` refuses dev keys, mock verifiers and other unsafe defaults |
| `DPDP_DATABASE_URL` | `postgresql://dpdp_app@localhost/dpdp` | Connection for the API and the worker (the `dpdp_app` role) |
| `DPDP_OWNER_DSN` | | Schema owner, used only by `scripts/migrate.py`, `bootstrap.py` and `replay_erasures.py platform` |
| `DPDP_APP_PASSWORD` | `dpdp_app` | Password the migration sets for `dpdp_app` (skipped if not allowed) |
| `DPDP_DB_POOL_MAX` | | Maximum database connections per process |
| `DPDP_KEYS_POOL_MAX` | 4 | Maximum connections per process for encryption-key lookups, kept apart from the main pool |
| `DPDP_PUBLIC_BASE_URL` | `http://localhost:8000` | Used in links sent to principals and processors |
| `DPDP_ALLOWED_EGRESS_HOSTS` | empty | Comma-separated hosts that webhooks and outbound calls may reach. Redirects are never followed |
| `DPDP_DSAR_SLA_DAYS` | `30` | DPDP rights-request deadline. Grievances are capped at 90 days whatever this says |
| `DPDP_VERIFY_CACHE_TTL` | `30` | `decision_ttl_seconds` returned by `verify`, so clients may cache briefly |

## Keys

| Provider | Variables |
| --- | --- |
| `DPDP_KMS_PROVIDER=env` (development) | `DPDP_MASTER_KEY`, `DPDP_SIGNING_SEED` (32 bytes each, base64), `DPDP_SIGNING_KEY_ID` |
| `DPDP_KMS_PROVIDER=vault` | `VAULT_ADDR`, `VAULT_TOKEN` or `VAULT_TOKEN_FILE`, `VAULT_CACERT`, `DPDP_VAULT_TRANSIT_MOUNT` (`transit`), `DPDP_VAULT_KEK_KEY` (`dpdp-kek`), `DPDP_VAULT_SIGNING_KEY` (`dpdp-signing`) |
| `DPDP_KMS_PROVIDER=pkcs11` (HSM, `pip install ".[hsm]"`) | `PKCS11_LIB`, `PKCS11_TOKEN`, `PKCS11_PIN`, `PKCS11_KEK_LABEL` (`dpdp-kek`), `PKCS11_SIGNING_LABEL` (`dpdp-signing`) |

## Staff sign-in

| Variable | Meaning |
| --- | --- |
| `DPDP_OIDC_ISSUER`, `DPDP_OIDC_AUDIENCE`, `DPDP_OIDC_JWKS_URL` | Your identity provider for API bearer tokens |
| `DPDP_OIDC_REQUIRE_MFA` (`true`), `DPDP_OIDC_MFA_ACR` | Tokens without an accepted `acr`/`amr` value are refused |
| `DPDP_OIDC_TENANT_CLAIM` (`dpdp_tenant`) | Claim that names the tenant |
| `DPDP_ROLE_SCOPES` | JSON map of role to scopes, replacing the defaults (`dpdp-admin`, `dpo`, `privacy-ops`, `security`, `auditor`) |
| `DPDP_UI_OIDC_ISSUER`, `DPDP_UI_OIDC_CLIENT_ID`, `DPDP_UI_OIDC_SCOPE` | Console sign-in (authorization code with PKCE) |
| `DPDP_UI_ALLOW_API_KEY_LOGIN` (`true`) | Set `false` in production to allow SSO only |
| `DPDP_AUTH_CACHE_SECONDS` (`15`) | How long a validated API key is cached per process. Operator suspensions clear it at once |

## Messages to principals

| Channel | Variables |
| --- | --- |
| Email | `DPDP_SMTP_HOST`, `DPDP_SMTP_PORT` (587), `DPDP_SMTP_USER`, `DPDP_SMTP_PASSWORD`, `DPDP_SMTP_FROM`, `DPDP_SMTP_STARTTLS` (`true`) |
| SMS | `DPDP_SMS_URL`, `DPDP_SMS_AUTH_HEADER`, `DPDP_SMS_SENDER_ID`, `DPDP_SMS_BODY_TEMPLATE`, `DPDP_SMS_DLT_TEMPLATES` (JSON map of template to DLT id) |
| Air-gapped | `DPDP_OUTBOX_DIR`: with no channel configured, messages are written here for an approved relay |

## Evidence storage

| Variable | Meaning |
| --- | --- |
| `DPDP_WORM_BUCKET`, `DPDP_WORM_ENDPOINT` | S3 or MinIO bucket with Object Lock for audit checkpoints (`pip install ".[s3]"`) |
| `DPDP_WORM_MODE` (`COMPLIANCE`), `DPDP_WORM_RETAIN_DAYS` | Object Lock mode and retention |

## Children and guardians

| Variable | Meaning |
| --- | --- |
| `DPDP_DIGILOCKER_CLIENT_ID`, `_CLIENT_SECRET`, `_REDIRECT_URI`, `_AUTHORIZE_URL`, `_TOKEN_URL`, `_USERINFO_URL`, `_DOB_FIELD` | DigiLocker as the guardian verifier |
| `DPDP_AGE_TOKEN_ISSUER`, `DPDP_AGE_TOKEN_PUBLIC_KEY_PEM` | Accept virtual age tokens from a trusted issuer |

## Laws

| Variable | Meaning |
| --- | --- |
| `DPDP_REGIME_DIR` | Folder of JSON packs that override or add to the built-in ones (same `code` wins) |
| `DPDP_HOLIDAYS_<CODE>` | Public holidays for business-day and working-day counts, e.g. `DPDP_HOLIDAYS_CCPA=2026-12-25,2027-01-01` |
| `DPDP_NTP_CHECK` | `1` makes the worker check the clock daily for tenants with the CERT-In pack |
| `DPDP_NTP_SERVERS` | Defaults to `samay1.nic.in,samay2.nic.in,time.nplindia.org`. Air-gapped sites use an internal server traceable to these |

## Monitoring and housekeeping

| Variable | Default | Meaning |
| --- | --- | --- |
| `DPDP_LOG_FORMAT` | `json` in production | `json` or `text` |
| `DPDP_LOG_LEVEL` | `INFO` | |
| `DPDP_METRICS_TOKEN` | | Bearer token for `/metrics`. Unset leaves it open, so keep it off the public ingress |
| `DPDP_METRICS_COMPLIANCE` | `1` | `0` turns off the per-tenant compliance gauges on `/metrics` |
| `DPDP_METRICS_COMPLIANCE_TTL` | `60` | Seconds the compliance gauges are cached between scrapes |
| `DPDP_OTP_RETENTION_DAYS` | 1 | One-time codes |
| `DPDP_SESSION_RETENTION_DAYS` | 7 | Guardian verification sessions |
| `DPDP_DELIVERY_RETENTION_DAYS` | 30 | Delivered webhooks. Never below 180 days when the CERT-In pack is on |
| `DPDP_TIMER_RETENTION_DAYS` | 90 | Fired or cancelled timers |
| `DPDP_NOTIFY_RETENTION_DAYS` | 400 | Copies of messages sent to principals (never below 365) |

## Other

| Variable | Meaning |
| --- | --- |
| `DPDP_OPERATOR_TOKEN_SHA256` | Hex SHA-256 of the SaaS operator token. Unset disables the operator API |
| `DPDP_NER_MODEL` | Optional spaCy model for free-text discovery |
