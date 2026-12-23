# Install

You need PostgreSQL 16 and either Docker, Kubernetes, or Python 3.11+ with Node 20 for the UI build.

## Docker Compose (single host)

```bash
git clone https://github.com/dramitsinghindia/dpdp.git && cd dpdp
cp .env.example .env            # set real passwords, DPDP_MASTER_KEY and DPDP_SIGNING_SEED
docker compose up -d --build    # postgres, migrate, api, worker
docker compose run --rm migrate python scripts/bootstrap.py --slug acme --name "Acme Retail Pvt Ltd" --dpo-email dpo@acme.example
# prints the first admin API key: store it now, it is not shown again
```

Then open:

- the console at `http://localhost:8000/ui/console` (sign in with the admin key, or with SSO once `DPDP_UI_OIDC_*` is set),
- the principal portal at `http://localhost:8000/ui/portal/acme`,
- the interactive API reference at `http://localhost:8000/docs`.

![The console sign-in page. Use the admin key from bootstrap.py, or single sign-on once it is set up](../assets/screenshots/console-sign-in.png)
*The console sign-in page. Use the admin key from bootstrap.py, or single sign-on once it is set up.*

The same commands work on Windows in PowerShell with Docker Desktop. The `migrate` service already has the database owner's address with the password from `.env`, so you don't need to set any variable in your shell.

To check the installation end to end, run `python scripts/e2e_docker.py`: it builds the image, starts the production Compose file with TLS on `https://localhost:8443`, runs the journey test, and removes everything afterwards. See [Testing end to end](../operations-guide/testing-end-to-end.md#one-command-in-docker).

Generate the two secrets with:

```bash
python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"   # DPDP_MASTER_KEY
python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"   # DPDP_SIGNING_SEED
```

In production, use Vault or an HSM instead (see [Configuration](../configuration.md#keys)).

!!! tip "Building behind a proxy"
    The image builds the UI in a Node stage. Behind a TLS-inspecting proxy, pass its CA as a build secret: `docker build --secret id=ca,src=/path/to/ca.crt .`. If Docker Hub is unreachable, use a mirror: `docker build --build-arg BASE_IMAGE=<registry>/python:3.12-slim .`

## Production on Linux servers

Use the Ansible playbooks: they harden the servers, install Docker and PostgreSQL (with a streaming replica), set up TLS, deploy, migrate and schedule backups. See [Linux servers with Ansible](../operations-guide/ansible.md), or [Air-gapped install](../operations-guide/airgap.md) for sites with no internet. To run the production Compose file by hand, see the comments at the top of `deploy/compose/docker-compose.prod.yml`.

## Kubernetes (Helm)

```bash
helm install dpdp deploy/helm/dpdp-platform -n dpdp --create-namespace \
  --set image.repository=<your-registry>/dpdp-platform --set image.tag=1.5 \
  --set existingSecret=dpdp-secrets --set ingress.host=privacy.example.in
```

The chart deploys the API and the worker. It runs migrations in a pre-install and pre-upgrade job, and sets up an ingress that accepts only TLS 1.3. A default-deny NetworkPolicy allows egress only to Postgres, DNS and the webhook CIDRs you list. Put the secrets in `existingSecret`, filled from Vault, External Secrets or sealed-secrets. See `deploy/helm/dpdp-platform/values.yaml` for every value. Add `--set monitoring.enabled=true` for the bundled Prometheus and Grafana (see [Monitoring](../operations-guide/monitoring.md)).

## Local checkout

```bash
pip install -e ".[test]"
export DPDP_OWNER_DSN=postgresql://postgres@localhost/dpdp
python scripts/migrate.py
python scripts/bootstrap.py --slug acme --name "Acme" --dpo-email dpo@acme.example
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp uvicorn dpdp.main:app --reload
DPDP_DATABASE_URL=postgresql://dpdp_app@localhost/dpdp python -m dpdp.worker
cd web && npm install && npm run dev   # UI on :5173, proxying /v1 to :8000
```

`npm run build` writes the production UI into `dpdp/static/ui`, which the API serves at `/ui`.

## Database roles

`scripts/migrate.py` runs as the schema owner (`DPDP_OWNER_DSN`). It creates two login roles:

- `dpdp_app`: the API and worker. It has no superuser rights and no `BYPASSRLS`.
- `dpdp_auditor`: read-only access for auditors, without tenant secrets.

The owner does not need to be a superuser. If a DBA created the roles, the migration leaves their passwords alone.
