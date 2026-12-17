# Development and testing

## Running the tests

```bash
pip install -e ".[test]"
DPDP_TEST_OWNER_DSN=postgresql://postgres@localhost/postgres pytest -q
```

The tests create a scratch database and run against real PostgreSQL, not mocks, so they exercise row-level security, triggers and grants. They cover every module, the law packs' date rules and duties, the security packs, the portal, key lifecycle, housekeeping, the offline audit verifier and the erasure replay.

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
