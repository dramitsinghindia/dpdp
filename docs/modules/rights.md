# Rights and grievances

DPDP Sections 11 to 14 and Rule 14, plus the GDPR and CCPA rights when those packs are on. Code: `dpdp/modules/rights.py`.

![Rights requests and grievances, with their deadlines](../assets/screenshots/console-rights-requests.png)
*Rights requests and grievances, with their deadlines.*

![One request: fulfilment tasks for each system, the SLA history and closing it](../assets/screenshots/console-rights-request-detail.png)
*One request: fulfilment tasks for each system, the SLA history and closing it.*

## Request types

| Type | DPDP | GDPR / UK GDPR | CCPA |
| --- | --- | --- | --- |
| `access` | ✓ | ✓ | Right to know |
| `correction`, `completion` | ✓ | ✓ | `correction` |
| `updating` | ✓ | | |
| `erasure` | ✓ | ✓ | Right to delete |
| `nomination` | ✓ | | |
| `grievance` | ✓ (90 days at most) | complaint to the controller | |
| `restriction`, `portability`, `objection` | | ✓ | `portability` |
| `opt_out`, `limit_sensitive` | | | ✓ |

A request is made under one law (`regime`, default: the first enabled privacy law). The deadline, any extension and any acknowledgement time come from that law's pack; see the [law pages](../laws/index.md).

## What happens

1. `POST /v1/rights/requests` (or the portal). The principal must already be known. Guardians and invoked nominees can act for someone.
2. An acknowledgement goes out at once with the due date. SLA timers fire at 50%, 80% and 100%; the last one escalates to the DPO.
3. Fulfilment starts automatically:
    - access, portability, correction and restriction create one task per system that holds the person's data (from the data map);
    - erasure withdraws consent and starts the [erasure cascade](lifecycle.md), which closes the request when every system and processor has confirmed;
    - opt-outs and objections take effect at once and close the request.
4. Staff complete tasks, or record an exception with a reason the person will be told, and close the request. `GET .../access-report` lists the data held, the processing and every processor it was shared with.

## Extensions and pauses

- `POST /v1/rights/requests/{id}/extend` uses the extension the law allows (GDPR: two more months; CCPA: 45 more days), once, before the deadline, and tells the person why.
- `POST .../await-requester` pauses the clock under UK GDPR Article 12A while you wait for information you reasonably need; `POST .../resume` adds the paused time to the deadline. Other laws refuse it.
