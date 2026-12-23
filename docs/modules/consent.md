# Consent and notices

DPDP Sections 5 and 6, Rules 3 and 4. Code: `dpdp/modules/consent.py`.

![Consent and notices in the console](../assets/screenshots/console-consent-notices.png)
*Consent and notices in the console.*

## Purposes

A purpose is what you use data for. Each has a code, a title, data categories and a **legal basis**:

| Basis | Law | `verify` answer |
| --- | --- | --- |
| `consent` | all | allow only with a current grant |
| `legitimate_use` | DPDP s.7 (needs the clause) | allow |
| `contract`, `legal_obligation`, `vital_interests`, `public_task` | GDPR Art. 6 | allow |
| `legitimate_interests` | GDPR Art. 6(1)(f) (needs a note) | allow, unless the person objected |
| `notice` | CCPA notice at collection | allow, unless the person opted out |

A basis is accepted only if an enabled law allows it. Tag purposes with `tracking`, `behavioural_monitoring`, `profiling` or `targeted_ads` and they are refused for children unless a Rule 12 exemption is recorded. CCPA purposes can carry `opt_out_category` (`sale`, `share`, `sensitive`).

## Notices

`POST /v1/notices` creates a version with an item per purpose and locale. Publishing (`/versions/{n}/publish`) checks that English and all 22 Eighth Schedule languages are present, or that a DPO waiver is recorded, and fixes the content hash. Consent always points at the exact notice item the person saw. The public copy is at `GET /v1/public/{tenant}/notices/{code}`.

## Recording consent

`POST /v1/consent` takes the principal reference, the notice (code, version, content hash), one decision per purpose, the channel and evidence (IP, user agent). It returns a **signed receipt** and a withdraw link. Children and people with a lawful guardian get `202 pending_guardian` until a verified guardian consents.

Every decision is a row in the append-only, hash-chained ledger. `GET /v1/consent/history` replays it; `POST /v1/consent/receipts/verify` checks a receipt's signature.

## Checking consent before processing

```http
GET /v1/consent/verify?principal_ref=cust_42&purpose=marketing_email
```

The answer is `allow` or `deny` with a reason (`no_consent`, `withdrawn`, `expired`, `minor_restricted_purpose`, `guardian_consent_pending`, `opted_out`, `gpc_opt_out`, `objected`, `unknown_purpose` and so on). It **fails closed**: if the decision cannot be made, the answer is `deny` with `decision_unavailable`. Pass `at=` to ask what the answer was at a past time, and `gpc=true` when the visitor's browser sent `Sec-GPC: 1`. `POST /v1/consent/verify:batch` checks up to 500 pairs.

## Withdrawal

`POST /v1/consent/withdraw` (or the portal, or a Consent Manager) records the withdrawal, emits `consent.withdrawn` to subscribers and tracks each one's acknowledgement (`POST /v1/consent/withdrawals/{id}/ack`). Unacknowledged halts show as overdue in the dashboard. If a retention policy for that purpose says to erase on withdrawal, the erasure cascade starts for the data held only for that purpose (Section 8(7)(a)).

## Consent Managers

Registered Consent Managers post signed events to `POST /v1/integrations/{tenant}/consent-managers/{cm}/events` and pull a digest from `GET /v1/integrations/consent-managers/{cm}/digest`. Changes made here are sent back to them on `consent.v1`, except to the one that originated the change.
