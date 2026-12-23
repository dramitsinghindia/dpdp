# DPDP Compliance Platform

A self-hosted platform that gives a Data Fiduciary the controls and the evidence that India's **Digital Personal Data Protection Act, 2023** and **DPDP Rules, 2025** require. It also covers the **EU GDPR**, **UK GDPR** and **California CCPA/CPRA**, plus India's **CERT-In Directions 2022** and **IT Act section 70** protected-system rules.

![The compliance overview in the DPO console: a score for each law, every failing check with a link to fix it, and what is due next](assets/screenshots/console-compliance-overview.png)
*The compliance overview in the DPO console: a score for each law, every failing check with a link to fix it, and what is due next.*

It runs on PostgreSQL 16 and Python 3.11+, sends no telemetry and works air-gapped. One API serves three web front ends:

- a **console** for the DPO and privacy team,
- a **self-service portal** for Data Principals (in English and Hindi),
- a **vendor portal** for processor attestations.

<div class="grid cards" markdown>

- **[Install](getting-started/install.md)**: Docker Compose, Kubernetes (Helm) or a local checkout.
- **[First steps](getting-started/first-steps.md)**: create a tenant, load demo data, and take a tour.
- **[Architecture](architecture.md)**: how the modules, the database, the worker and the keys fit together.
- **[Law packs](laws/index.md)**: deadlines, legal bases and breach duties for each law, generated from the rule packs.
- **[API](api/index.md)**: authentication, scopes, errors, webhooks, and every endpoint.
- **[Operations](operations.md)**: backups, monitoring, key rotation, upgrades and drills.
- **[Testing end to end](operations-guide/testing-end-to-end.md)**: check a deployment before real data goes in.
- **[Release notes](release-notes.md)**: what changed in each version.

</div>

## What it does

| Area | Highlights |
| --- | --- |
| Consent and notices | Versioned, hashed notices in 23 languages; an append-only, hash-chained consent ledger; signed receipts; a fail-closed `verify` decision point; one-click withdrawal; Consent Manager integration |
| Rights and grievances | Access, correction, erasure, nomination, grievances, plus GDPR and CCPA rights; SLA clocks with escalation; extensions and stop-the-clock where the law allows |
| Retention and erasure | Retention policies, inactivity sweeps, a 48-hour pre-erasure notice, cascading erasure to systems and processors with receipts, legal holds, and an erasure journal for backup restores |
| Breaches and incidents | A 72-hour Board clock, drafts with field checks, DPO approval, drills, and per-law duties (GDPR 72 hours, CCPA 30 days, CERT-In 6 hours, NCIIPC) |
| Processors and data map | Processor registry, DPA checks, attestations, systems and assets, lineage, a generated RoPA, and PII discovery for Indian identifiers |
| Governance | DPIAs, an algorithm register with fairness tests, the annual SDF audit cycle, a dashboard, and a signed audit export that can be verified offline |
| Security | Row-level security on every tenant table, envelope encryption with Vault or an HSM, a signed, hash-chained audit log, scoped API keys, and OIDC with MFA for staff |

!!! warning "Not legal advice"
    The rule packs were checked against official sources on the date each one shows. Laws change. Have counsel confirm the deadlines and formats before you rely on them. See the [legal note](legal.md).
