# Console

`/ui/console`, for the DPO, privacy operations, security and auditors. Staff sign in with SSO (OIDC with MFA); an API key works for initial setup unless `DPDP_UI_ALLOW_API_KEY_LOGIN=false`.

![Compliance overview](../assets/screenshots/console-compliance-overview.png)
*Compliance overview.*

![Activity dashboard](../assets/screenshots/console-activity-dashboard.png)
*Activity dashboard.*

![API keys: create, rotate and revoke keys for your applications](../assets/screenshots/console-api-keys.png)
*API keys: create, rotate and revoke keys for your applications.*

| Page | What you do there |
| --- | --- |
| Compliance overview | The landing page: a score for each law you have turned on, what is overdue, what falls due in the next 14 days, and rights requests month by month |
| Activity dashboard | Open and overdue work across all modules |
| Rights & grievances | Work requests, complete tasks, extend, pause, close, escalate |
| Breaches | Report incidents and drills, draft and approve intimations, track every law's duties |
| Consent & notices | Purposes, legal bases, notices and publication |
| Retention & erasure | Policies, cascades, legal holds, journal |
| Data map & RoPA | Systems, assets, lineage, RoPA download |
| Processors | Registry, DPAs, attestations |
| Governance & SDF | DPIAs, algorithms and fairness tests, SDF audit cycle |
| Audit & export | Search the audit log, verify the chain, download the signed export |
| Laws | Turn laws on and off, choose the default, read each pack |
| Cyber security | CERT-In point of contact, ISSC and CISO, controls and evidence, protected systems and authorised personnel |
| API keys | Create, rotate (with a grace period) and revoke keys; see expiry and last use |

What a person can do depends on their scopes (see [Using the API](../api/index.md#scopes)).

## The compliance overview

Each law's score is the share of its checks that pass. Nothing is weighted by guesswork, and every failing check is listed with a link to the page where you fix it. The same data is at `GET /v1/compliance/overview` (scopes `governance:admin`, `audit:read`, `security:admin` or `admin`).

| Law | What is checked |
| --- | --- |
| Every privacy law | No overdue rights requests; no overdue breach notifications |
| DPDP | Breach reports to the Board on time; withdrawals acknowledged by every system; a notice published in all 23 languages; DPO or contact published; retention policies set; erasure receipts from every system and processor; a checked contract for every processor |
| GDPR and UK GDPR | Every legitimate-interests purpose describes the interest |
| CCPA | Opt-outs reached every downstream system |
| CERT-In and section 70 | Each required role appointed; each recurring control done on time (a control counts as passing while it is due soon) |

## Accessibility

The console and portal are tested against WCAG 2.1 A and AA with axe-core on every page the browser tests visit. Form fields have labels, status colours meet 4.5:1 contrast, the focus outline is visible, and a "Skip to content" link is the first thing a keyboard user reaches.
