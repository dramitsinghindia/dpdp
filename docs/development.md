# Development and testing

## Running the tests

```bash
pip install -e ".[test]"
DPDP_TEST_OWNER_DSN=postgresql://postgres@localhost/postgres pytest -q
```

The tests create a scratch database and run against real PostgreSQL, not mocks, so they exercise row-level security, triggers and grants. They cover every module, the law packs' date rules and duties, the security packs, the portal, key lifecycle, housekeeping, the offline audit verifier and the erasure replay.

## Browser tests and accessibility

The browser tests in `web/e2e` use Playwright. They sign in to the console with an API key, check the compliance overview, open a rights request, record a breach with CERT-In and NCIIPC duties, visit the main pages, and sign in to the portal with a one-time code to opt out and make a request. Every page they visit is also checked with axe-core against WCAG 2.1 A and AA, and any violation fails the test.

```bash
DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp python scripts/migrate.py
cd web && npm install && npx playwright install chromium && npm run build
DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp DPDP_DATABASE_URL=postgresql://dpdp_app:dpdp_app@localhost/dpdp npm run e2e
```

The test run starts the API on port 8092 (set `E2E_BASE_URL` to use one that is already running), and `scripts/e2e_setup.py` creates a fresh tenant with demo data for every law. Sign-in codes are written to `DPDP_OUTBOX_DIR`, where the tests read them. CI runs these tests in the `e2e` job on every push and pull request, and uploads the Playwright report when a test fails.

The same job first runs `scripts/e2e_journey.py`, which drives a running API and worker through every module. To run the journey or the browser tests against a deployed server instead, see [Testing end to end](operations-guide/testing-end-to-end.md).

## Sample data for every law

```bash
python scripts/seed_demo.py --platform http://localhost:8000 --api-key <admin key of a new tenant> --all-laws
```

Without `--all-laws` you get DPDP data only. With it, the seed also turns on GDPR, CCPA, CERT-In and IT Act section 70 and adds data for each. That covers contract and legitimate-interests purposes, a GDPR portability request with an extension, CCPA opt-outs from the Global Privacy Control signal and requests, a CERT-In point of contact, and a protected system with its people and activities. It also adds a ransomware incident on that system. Two s.70 roles are left empty on purpose, so the overview has gaps to show.

## Checks

```bash
ruff check dpdp scripts tests
bandit -q -r dpdp scripts -ll
cd web && npx tsc --noEmit && npm run build
```

## The UI

```bash
cd web && npm install && npm run dev   # http://localhost:5173, proxying /v1 to :8000
```

`npm run build` writes `dpdp/static/ui`, which is committed so the Python package serves it without Node.

## Documentation

This site is built with MkDocs Material from `docs/`. Law pages and the endpoint reference are generated:

```bash
pip install mkdocs-material
python scripts/gen_docs.py     # regenerate laws/*.md, api/endpoints.md, api/openapi.json
mkdocs serve                   # http://127.0.0.1:8000
```

CI fails if the generated pages are out of date. Pushing to `main` publishes the site to GitHub Pages.

## Migrations

Add a new numbered file in `migrations/`. Grant the app role only what it needs, enable tenant RLS on new tables with `SELECT core.enable_tenant_rls('schema.table')`, and add a test.
