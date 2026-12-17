# Linux servers with Ansible

The playbooks in `deploy/ansible` install the platform on plain Linux servers, on-premise or in a cloud, with or without internet access. They are safe to re-run: the same command installs, repairs and upgrades.

Supported: Ubuntu 22.04 and 24.04, Debian 12, and RHEL, Rocky or AlmaLinux 9, on Intel (amd64) or ARM (arm64).

## What the playbooks do

| Role | Hosts | What it does |
| --- | --- | --- |
| `common` | all | Time sync to the NIC and NPL servers (`samay1.nic.in`, `samay2.nic.in`, `time.nplindia.org`), as CERT-In Direction (i) asks; SSH hardening (keys only, no root); kernel hardening; audit rules; a default-deny firewall with SSH open only to your admin networks; automatic security updates |
| `postgresql` | `dpdp_db_primary`, `dpdp_db_replica` | PostgreSQL 16 from the PGDG repository, TLS 1.3 only, `scram-sha-256` passwords, access only from app hosts and replicas. Replicas are cloned with `pg_basebackup` and follow the primary by streaming replication through a replication slot |
| `backup` | `dpdp_db_primary` | A daily `pg_dump` (and roles) at 01:30, with checksums, optional GPG encryption, optional copy to another host by rsync, and pruning after the retention period |
| `docker` | `dpdp_app` | Docker Engine and the Compose plugin, with log rotation, `no-new-privileges` and `live-restore` |
| `tls` | `dpdp_app` | Installs your certificate, or makes a self-signed one for testing |
| `app` | `dpdp_app` | Copies the production Compose files, writes `.env` from the inventory and Ansible Vault, loads or pulls the images, runs the migrations once, starts the stack and checks `/healthz` through the proxy |

The app hosts run the production Compose file (`deploy/compose/docker-compose.prod.yml`). It runs the API replicas, the worker and an nginx proxy that accepts TLS 1.3 only. PgBouncer is optional, and so are Prometheus, Grafana and postgres_exporter. Every container runs with a read-only file system, no Linux capabilities and `no-new-privileges`.

## Before you start

On the machine you run Ansible from:

```bash
pip install ansible-core
cd deploy/ansible
ansible-galaxy collection install -r requirements.yml -p ./collections
```

1. Edit `inventories/prod/hosts.yml` with your host names (and `ansible_host` addresses).
2. Edit `inventories/prod/group_vars/all/main.yml`: the hostname, image, replicas, monitoring and backup settings, and your certificate files.
3. Make the secrets file, fill it in and encrypt it:

    ```bash
    cp inventories/prod/group_vars/all/vault.yml.example inventories/prod/group_vars/all/vault.yml
    python3 -c "import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())"   # for each key
    ansible-vault encrypt inventories/prod/group_vars/all/vault.yml
    ```

The playbook refuses to start if a password is missing or shorter than 16 characters.

## Install or update

```bash
ansible-playbook -i inventories/prod/hosts.yml site.yml --ask-vault-pass
```

App hosts are updated one at a time, and the migrations run on the first. Then create the first tenant on any app host:

```bash
cd /opt/dpdp/compose && docker compose -f docker-compose.prod.yml run --rm \
  -e DPDP_OWNER_DSN="postgresql://postgres:<owner password>@<db host>/dpdp?sslmode=require" \
  migrate python scripts/bootstrap.py --slug acme --name "Acme Retail Pvt Ltd" --dpo-email dpo@acme.example
```

## Upgrade

```bash
ansible-playbook -i inventories/prod/hosts.yml upgrade.yml --ask-vault-pass -e dpdp_version=1.5.0
```

It takes a backup first, then rolls the app hosts one by one.

## Backups and restore

`backup.yml` takes a backup now. Dumps are in `/var/backups/dpdp` on the primary. To restore into an empty database:

```bash
pg_restore --clean --if-exists --dbname dpdp dpdp-<timestamp>.dump
```

Then follow [After a backup restore](../operations.md#after-a-backup-restore) to re-apply erasures made since the dump. For point-in-time recovery, add pgBackRest or WAL archiving on top. The daily dump is the floor, not the ceiling.

## Environments

There are three inventories: `dev` puts everything on one VM, `staging` uses one app host and one database host, and `prod` has two app hosts, a primary and a streaming replica. Copy one to add more.

## Air-gapped sites

See [Air-gapped install](airgap.md).
