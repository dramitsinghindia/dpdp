# Air-gapped install

For networks with no internet access, one archive carries everything the servers need.

## What is in the bundle

| Folder | Contents |
| --- | --- |
| `images/` | `docker save` archives of the app, PostgreSQL, nginx, PgBouncer, Prometheus, Grafana and postgres_exporter, for one CPU architecture |
| `deploy/` | The Compose files, the Helm chart (with the dashboards and alert rules) and the Ansible playbooks |
| `collections/` | The Ansible collections the playbooks use |
| `packages/` | OS packages for Docker and PostgreSQL that you add (see below) |
| `install.sh` | Checks every file against `SHA256SUMS`, installs the collections and runs the playbook |

Each release publishes the bundles for `amd64` and `arm64` on the GitHub release page, with a `.sha256` file. You can also build one yourself on a machine with internet access and Docker:

```bash
scripts/make_airgap_bundle.sh --version 1.5.0 --arch amd64 --os-packages ./os-packages --out dist/
```

## OS packages

Docker and PostgreSQL come from your operating system's packages, and those depend on the exact OS release, so the bundle doesn't guess. Download them on a connected machine with the same OS (or from your internal mirror) into `os-packages/debian/` or `os-packages/redhat/` and pass `--os-packages`:

```bash
# Ubuntu 24.04 example
apt-get download docker-ce docker-ce-cli containerd.io docker-compose-plugin postgresql-16 postgresql-client-16 \
  postgresql-common postgresql-client-common libpq5 python3-psycopg2
```

If your servers already have Docker and PostgreSQL from an internal mirror, skip this.

## Install

Copy the archive into the isolated network by your approved process, then on the Ansible control machine:

```bash
sha256sum -c dpdp-airgap-1.5.0-linux-amd64.tar.gz.sha256
tar xzf dpdp-airgap-1.5.0-linux-amd64.tar.gz && cd dpdp-airgap-1.5.0-linux-amd64
# edit deploy/ansible/inventories/prod (hosts, settings, vault.yml) as in the Ansible guide
./install.sh inventories/prod/hosts.yml
```

`install.sh` runs the same playbook with `dpdp_airgap=true`. It copies the images and packages to each host and loads them, so nothing is downloaded. Set `common_ntp_servers` to your internal time source if the NIC and NPL servers are not reachable. A source traceable to them still meets CERT-In Direction (i).

## Kubernetes without internet

Load the images from `images/` into your internal registry (`docker load` then `docker push`), set `image.repository` and the `monitoring.*.image` values to it, and install the chart from `deploy/helm/dpdp-platform`.
