# Cyber security: CERT-In and protected systems

Code: `dpdp/modules/security.py`, packs `cert_in` and `it_act_70`. Scope: `security:admin`.

![Cyber security: CERT-In and protected-system controls, required roles and evidence](../assets/screenshots/console-cyber-security.png)
*Cyber security: CERT-In and protected-system controls, required roles and evidence.*

## CERT-In Directions, 28 April 2022

Applies to service providers, intermediaries, data centres, body corporates and government organisations.

| Direction | What the platform does |
| --- | --- |
| Report incidents within 6 hours of noticing them | Every incident gets a CERT-In duty due 6 hours after `aware_at`, with reminders. Choose one of the 20 Annexure I types. `GET /v1/breaches/{id}/cert-in-report` gathers the facts to file |
| Designate a point of contact | `POST /v1/security/contacts` with role `cert_in_poc` |
| Keep ICT logs for 180 days | The audit log is kept far longer; webhook delivery records are never deleted before 180 days while the pack is on. Your other systems' logs stay your responsibility |
| Synchronise clocks to NIC or NPL | `POST /v1/security/ntp-check`, or `DPDP_NTP_CHECK=1` for a daily check, records the offset as evidence |

## Protected systems (IT Act section 70, Rules of 2018)

Only for systems the Government has declared protected by notification.

- **Register** each system with its notification (`POST /v1/security/protected-systems`).
- **People**: ISSC chair, IT head, CISO, Financial Advisor and NCIIPC representative (`/contacts`). Appointing someone ends the previous holder's term, which stays on record.
- **Authorised personnel** per system, with a yearly review that must keep or revoke every grant (`/personnel-review`).
- **Evidence** for each control (`POST /v1/security/activities`): ISMS reviews, ISSC approvals, validation assessments every two years, V/T/R analyses yearly, audits, crisis plan, SLAs, C-SOC and NOC, information shared with NCIIPC. Evidence is append-only; store the report elsewhere and record its location and SHA-256.
- **Compliance view** (`GET /v1/security/compliance`): who is missing, and for each control and system when it was last done, when it is next due, and whether it is overdue.
- **Incidents** touching a protected system get an NCIIPC duty.

Periods the rules fix are marked statutory. Where the rules say "periodically", the pack suggests a yearly cycle; change it with an override pack.
