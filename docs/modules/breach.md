# Breaches and incidents

DPDP Section 8(6) and Rule 7, plus the duties of every enabled law. Code: `dpdp/modules/breach.py`.

![The breach register](../assets/screenshots/console-breaches.png)
*The breach register.*

![One incident: the clock, notification duties under each law, and drafting intimations](../assets/screenshots/console-breach-detail.png)
*One incident: the clock, notification duties under each law, and drafting intimations.*

## The DPDP flow

1. **Report** (`POST /v1/breaches`) with `detected_at` and `aware_at`. The 72-hour clock for the Board's detailed report starts at `aware_at`. Triage suggests a severity.
2. **Identify** affected people (`POST .../affected`).
3. **Draft** intimations: to the affected principals, the Board's initial intimation, and the detailed report. Drafts are pre-filled and checked against the Rule 7 contents.
4. **Approve** (a DPO with `breach:approve`), then **send**. Principal notices go through the notification channels; Board filings record the acknowledgement number.
5. **Extensions** move the deadline only when a grant is recorded.
6. **Close** only after the detailed report is filed, or with a written reason (at least 20 characters) why none was needed.

Reminders fire 48, 24 and 6 hours before the deadline and at it. An incident recorded after its deadline has already passed gets the "deadline reached" alert on the worker's next pass (within a minute), so it shows as overdue at once. Duties under other laws, such as CERT-In's 6 hours, work the same way. `GET .../evidence-pack` gives a signed record of the whole incident.

## Duties under other laws

Each enabled law adds its own duties to the incident, listed under **Notification duties by law** in the console and as `obligations` in the API:

| Law | Duty | Due |
| --- | --- | --- |
| GDPR / UK GDPR | supervisory authority / ICO | 72 hours from awareness |
| GDPR / UK GDPR | data subjects, when the risk is high | without undue delay |
| CCPA | affected California residents | 30 days |
| CCPA | Attorney General, when over 500 residents | 15 days after the residents were notified |
| CERT-In | CERT-In | 6 hours from noticing |
| IT Act s.70 | NCIIPC, when a protected system is affected | per NCIIPC's incident response SOP |

Mark each one done or not required, with a note (`POST .../obligations/{id}`). An incident with open duties cannot be closed without a reason. For CERT-In, `GET .../cert-in-report` gathers the facts CERT-In asks for.

## Drills

Set `is_drill` to rehearse. The whole workflow runs, but nothing is sent to principals, regulators or subscribers. `GET .../drill-report` gives a signed timing report with a pass or fail against the 72-hour window.
