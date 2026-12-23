# Release notes

Container images are published to `ghcr.io/dramitsinghindia/dpdp` when a `v*` tag is pushed, signed with cosign and shipped with an SBOM and air-gapped bundles. See [Upgrades](operations.md) for how to move between versions: run the migrations, then replace the API and worker containers.

## 1.5.1 (23 December 2026)

Fixes found by testing a production-style installation end to end. Upgrade from 1.5 needs no migration.

- **Legal holds now reach processors.** A hold on a person used to stop erasure in your own systems only; the erasure request still went to processors holding a copy. Now every task is held, and released together.
- **Late breach reports raise an alert.** An incident recorded after its deadline had passed got no reminder at all. It now gets "deadline reached" on the worker's next pass and shows as overdue. The same applies to duties under other laws, such as CERT-In's 6 hours.
- **No more stalled writes at peak traffic.** With 10 or more writes at once in one API process, every database connection could end up waiting for another, and writes timed out after 30 seconds. Encryption keys are now cached and looked up on a small pool of their own (`DPDP_KEYS_POOL_MAX`, default 4). Count 14 connections per process instead of 10 when sizing PostgreSQL.
- **New: end-to-end journey test.** `scripts/e2e_journey.py` drives a running deployment through every module and reports PASS or FAIL per step. CI runs it on every push. The browser and accessibility tests can now target a deployed server. See [Testing end to end](operations-guide/testing-end-to-end.md).
- Measured throughput on the [Scaling](operations-guide/scaling.md) page, and the key format explained in `deploy/compose/.env.example`.

## 1.5 (18 December 2026)

- **Deployment:** Ansible playbooks for Linux servers (PostgreSQL with backups and a replica, Docker, TLS, the app), a production Docker Compose file with an nginx TLS 1.3 proxy, and an air-gapped bundle for each CPU architecture.
- **Monitoring:** optional Prometheus and Grafana with three dashboards (platform health, compliance operations, executive scores) and 15 alert rules. Compliance metrics on `/metrics` carry no personal data.
- **Releases:** multi-architecture images (amd64 and arm64), signed, with an SBOM and build provenance.
- Fix: with more than one API replica, a law turned on in one replica could take up to 30 seconds to apply in the others.

## 1.4 (17 December 2026)

- **Compliance overview:** a score for each enabled law, every failing check with a link to fix it, and deadlines due in the next 14 days.
- Demo data across every law (`scripts/seed_demo.py --all-laws`).
- Browser tests of the console and portal with WCAG 2.1 AA checks, and the accessibility problems they found fixed.

## 1.3 (17 December 2026)

- **Cyber security packs:** CERT-In Directions 2022 (6-hour reporting, point of contact, log retention, clock sync) and IT Act section 70 protected systems (authorised personnel, yearly reviews, ISSC roles, NCIIPC duties).

## 1.2 (17 December 2026)

- **Other privacy laws:** rule packs for the EU GDPR, UK GDPR and CCPA/CPRA, with their rights, deadlines, legal bases, breach duties and Global Privacy Control.
- Documentation site.

## Improvements after 1.0 (17 December 2026)

- API key lifecycle (expiry, rotation with a grace period, revocation), data housekeeping, faster consent checks, erasure replay after a backup restore, demo data, and the portal in Hindi.

## 1.0 (17 December 2026)

- First complete release: consent and notices, identity and guardians, rights and grievances, retention and erasure, breaches, processors and data map, governance and SDF duties, audit log with signed exports, the DPO console, the self-service and vendor portals, key management (environment, Vault, PKCS#11) and outbound channels.
