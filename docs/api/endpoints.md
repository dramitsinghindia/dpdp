# Endpoint reference

!!! note "Generated"
    Generated from the running application's OpenAPI schema by `scripts/gen_docs.py`. The full schema is in [openapi.json](openapi.json); a running server also serves it at `/docs`.

## admin

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/admin/api-clients` | List Clients |
| `POST` | `/v1/admin/api-clients` | Create Client |
| `POST` | `/v1/admin/api-clients/{client_id}/revoke` | Revoke Client |
| `POST` | `/v1/admin/api-clients/{client_id}/rotate` | Issue a replacement key with the same scopes; the old key stops working after the grace period. |
| `GET` | `/v1/admin/deliveries` | Deliveries |
| `POST` | `/v1/admin/keys/rewrap` | Run after rotating the KEK in Vault/HSM: re-wraps all DEKs under the newest KEK version. |
| `POST` | `/v1/admin/keys/rotate` | New data encryption key version for this tenant; existing data stays readable. |
| `POST` | `/v1/admin/subscribers` | Create Subscriber |
| `GET` | `/v1/public/{tenant_slug}/contact` | Rule 9: business contact of the DPO / designated person, published for principals. |

## breach

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/breaches` | List Incidents |
| `POST` | `/v1/breaches` | Report Incident |
| `GET` | `/v1/breaches/{incident_id}` | Get Incident |
| `PATCH` | `/v1/breaches/{incident_id}` | Update Incident |
| `POST` | `/v1/breaches/{incident_id}/affected` | Add Affected |
| `GET` | `/v1/breaches/{incident_id}/cert-in-report` | The facts CERT-In asks for, gathered from the incident record, for the 6-hour report. |
| `GET` | `/v1/breaches/{incident_id}/drill-report` | Go-live gate check: did the team get from awareness to a complete detailed report inside the window? |
| `GET` | `/v1/breaches/{incident_id}/evidence-pack` | Evidence Pack |
| `POST` | `/v1/breaches/{incident_id}/extensions` | Request Extension |
| `POST` | `/v1/breaches/{incident_id}/extensions/{extension_id}/decision` | Record Extension Decision |
| `POST` | `/v1/breaches/{incident_id}/intimations` | Draft Intimation |
| `POST` | `/v1/breaches/{incident_id}/intimations/{intimation_id}/approve` | Approve Intimation |
| `POST` | `/v1/breaches/{incident_id}/intimations/{intimation_id}/send` | Send Intimation |
| `POST` | `/v1/breaches/{incident_id}/obligations/{obligation_id}` | Complete Duty |

## consent

| Method | Path | Summary |
| --- | --- | --- |
| `POST` | `/v1/consent` | Record Consent |
| `GET` | `/v1/consent/history` | Full ledger for one principal, with per-purpose chain verification (proof of consent, s.6(10)). |
| `POST` | `/v1/consent/receipts/verify` | Anyone holding a receipt can check its signature offline or here. |
| `GET` | `/v1/consent/verify` | Verify |
| `POST` | `/v1/consent/verify:batch` | Verify Batch |
| `POST` | `/v1/consent/withdraw` | Withdraw |
| `GET` | `/v1/consent/withdrawals/{artifact_id}` | Withdrawal Status |
| `POST` | `/v1/consent/withdrawals/{artifact_id}/ack` | Ack Halt |
| `GET` | `/v1/integrations/consent-managers/{cm_code}/digest` | Per-principal digest of current state for consents that came through this Consent Manager. |
| `POST` | `/v1/integrations/{tenant_slug}/consent-managers/{cm_code}/events` | Consent Manager Event |
| `GET` | `/v1/notices` | List Notices |
| `POST` | `/v1/notices` | Create Notice Draft |
| `POST` | `/v1/notices/{notice_code}/versions/{version}/publish` | Publish Notice |
| `GET` | `/v1/public/{tenant_slug}/notices/{notice_code}` | Unauthenticated: what the SDK renders. Purpose items only, never bundled with T&Cs. |
| `GET` | `/v1/purposes` | List Purposes |
| `POST` | `/v1/purposes` | Create Purpose |

## governance

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/algorithms` | List Algorithms |
| `POST` | `/v1/algorithms` | Rule 13 due diligence: each algorithm that processes personal data records its assessment. |
| `GET` | `/v1/algorithms/{name}/fairness-tests` | List Fairness Tests |
| `POST` | `/v1/algorithms/{name}/fairness-tests` | Record a bias test of an algorithm's outcomes across groups (four-fifths rule, parity and equal opportunity). |
| `GET` | `/v1/audit/events` | Audit Events |
| `GET` | `/v1/audit/export` | Annual independent audit bundle (Rule 13): RoPA, DPIAs, algorithms, consent and DSAR statistics, |
| `GET` | `/v1/audit/verify` | Audit Verify |
| `GET` | `/v1/compliance/overview` | Overview |
| `GET` | `/v1/dashboard` | Dashboard |
| `POST` | `/v1/dpias` | Create Dpia |
| `POST` | `/v1/dpias/{dpia_id}/decision` | Decide Dpia |
| `GET` | `/v1/sdf/audit-cycles` | List Cycles |
| `POST` | `/v1/sdf/audit-cycles` | Create Cycle |
| `POST` | `/v1/sdf/audit-cycles/{cycle_id}/complete` | Close the cycle once the evidence is sealed and the annual DPIA is approved; opens the next cycle. |
| `POST` | `/v1/sdf/audit-cycles/{cycle_id}/prepare` | Draft the annual DPIA with the period's facts filled in, and seal the evidence bundle (hash and signature). |

## other

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/healthz` | Healthz |
| `GET` | `/v1/public/ui-config` | Public, non-secret settings for the web console (OIDC public client with PKCE). |

## platform-operator

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/platform/tenants` | List Tenants |
| `POST` | `/v1/platform/tenants` | Create Tenant |
| `PATCH` | `/v1/platform/tenants/{tenant_id}` | Update Tenant |

## portal

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/portal/mock-verifier` | Mock Verifier |
| `GET` | `/v1/portal/verifiers/digilocker/callback` | Digilocker Callback |
| `POST` | `/v1/portal/{slug}/login/start` | Login Start |
| `POST` | `/v1/portal/{slug}/login/verify` | Login Verify |
| `GET` | `/v1/portal/{slug}/me` | Me |
| `POST` | `/v1/portal/{slug}/me/consents/grant` | My Grant |
| `POST` | `/v1/portal/{slug}/me/consents/withdraw` | My Withdraw |
| `POST` | `/v1/portal/{slug}/me/guardian/verify` | Guardian Verify |
| `POST` | `/v1/portal/{slug}/me/privacy-choices` | Do Not Sell or Share / Limit Sensitive. No identity verification is needed to opt out (Regs 7026(c)). |
| `POST` | `/v1/portal/{slug}/me/requests` | My Request |
| `GET` | `/v1/portal/{slug}/me/requests/{request_id}` | My Request Status |
| `GET` | `/v1/vendor-portal/attestations/{token}` | Attestation Form |
| `POST` | `/v1/vendor-portal/attestations/{token}` | Attestation Submit |

## principals

| Method | Path | Summary |
| --- | --- | --- |
| `POST` | `/v1/principals/activity` | Apps report principal activity; resets inactivity clocks and cancels pending 48-hour erasures. |
| `POST` | `/v1/principals/guardian-verifications` | Record the outcome of verifying a parent (Rule 10) or a lawful guardian of a person with |

## privacy

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/admin/regimes` | Tenant Regimes |
| `PUT` | `/v1/admin/regimes` | Set Regimes |
| `GET` | `/v1/privacy/opt-outs` | Opt-out status, so a site can show 'Opt-Out Request Honored' (Regs 7025(c)(6)). |
| `POST` | `/v1/privacy/opt-outs` | Create Opt Out |
| `POST` | `/v1/privacy/opt-outs/revoke` | The consumer chose to opt back in (their own, separate action; never inferred). |
| `GET` | `/v1/regimes` | List Regimes |
| `GET` | `/v1/regimes/{code}` | Get Regime |

## retention-erasure

| Method | Path | Summary |
| --- | --- | --- |
| `POST` | `/v1/erasure/cascade` | Start Cascade |
| `GET` | `/v1/erasure/cascade/{cascade_id}` | Get Cascade |
| `GET` | `/v1/erasure/cascades` | List Cascades |
| `GET` | `/v1/erasure/journal` | Replayed by every system after a backup restore, before it goes live (scripts/replay_erasures.py). |
| `POST` | `/v1/erasure/receipts` | Erasure Receipt |
| `GET` | `/v1/legal-holds` | List Holds |
| `POST` | `/v1/legal-holds` | Place Hold |
| `POST` | `/v1/legal-holds/{hold_id}/release` | Release Hold |
| `POST` | `/v1/retention-policies` | Create Policy |

## rights

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/rights/requests` | List Requests |
| `POST` | `/v1/rights/requests` | Create Request |
| `GET` | `/v1/rights/requests/{request_id}` | Get Request |
| `GET` | `/v1/rights/requests/{request_id}/access-report` | Section 11: summary of personal data, processing activities, and every fiduciary and |
| `POST` | `/v1/rights/requests/{request_id}/await-requester` | Stop the clock while waiting for information reasonably needed (UK GDPR Art. 12A(5)). |
| `POST` | `/v1/rights/requests/{request_id}/close` | Close Request |
| `POST` | `/v1/rights/requests/{request_id}/escalate` | Escalate |
| `POST` | `/v1/rights/requests/{request_id}/extend` | Use the extension the law allows (GDPR/UK GDPR: two more months; CCPA: 45 more days). Once, before the deadline. |
| `POST` | `/v1/rights/requests/{request_id}/resume` | The requester answered: the paused time is added to the deadline. |
| `POST` | `/v1/rights/requests/{request_id}/tasks/{task_id}` | Update Task |

## security

| Method | Path | Summary |
| --- | --- | --- |
| `GET` | `/v1/security/activities` | List Activities |
| `POST` | `/v1/security/activities` | Record Activity |
| `GET` | `/v1/security/compliance` | What each enabled security pack needs, what is on record, and what is due or overdue. |
| `GET` | `/v1/security/contacts` | List Contacts |
| `POST` | `/v1/security/contacts` | Appointing someone to a role ends the previous holder's term (kept for the record). |
| `POST` | `/v1/security/ntp-check` | Check this platform's clock against DPDP_NTP_SERVERS (default: the NIC and NPL servers CERT-In names). |
| `GET` | `/v1/security/protected-systems` | List Systems |
| `POST` | `/v1/security/protected-systems` | Add System |
| `GET` | `/v1/security/protected-systems/{code}/personnel` | Personnel |
| `POST` | `/v1/security/protected-systems/{code}/personnel` | Grant |
| `POST` | `/v1/security/protected-systems/{code}/personnel-review` | The yearly review of who may access the system (Rule 3(3)(d)). Every active grant must be kept or revoked. |
| `POST` | `/v1/security/protected-systems/{code}/personnel/{grant_id}/revoke` | Revoke |

## vendors

| Method | Path | Summary |
| --- | --- | --- |
| `POST` | `/v1/attestations/campaigns` | Start Campaign |
| `POST` | `/v1/attestations/{attestation_id}/submit` | Submit Attestation |
| `POST` | `/v1/inventory/assets` | Upsert Asset |
| `POST` | `/v1/inventory/classify` | Classify sample values in memory; nothing is stored. |
| `POST` | `/v1/inventory/classify-text` | Find personal data in free text (tickets, notes, chat logs) and optionally return a redacted copy, for example |
| `GET` | `/v1/inventory/lineage` | Purpose -> asset -> processor graph for the lineage view. |
| `GET` | `/v1/inventory/ropa` | Record of Processing Activities generated from purposes, assets, processors and retention. |
| `POST` | `/v1/inventory/scan-findings` | Connectors push metadata-only findings; confident ones auto-create or refresh assets. |
| `POST` | `/v1/inventory/systems` | Create System |
| `GET` | `/v1/processors` | List Processors |
| `POST` | `/v1/processors` | Create Processor |
| `POST` | `/v1/processors/{code}/dpas` | Add Dpa |
