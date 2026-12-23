# Testing end to end

Run these checks on any deployment before you put real personal data in it: your laptop, staging, and production before go-live. They use the platform the way your applications and staff will, through the proxy and over TLS, so they prove the whole installation and not only the code.

| Check | What it proves | Time |
| --- | --- | --- |
| [One command in Docker](#one-command-in-docker) | The image and the production Compose file work on your machine, and every module works end to end | 2 to 5 minutes |
| [Journey test](#journey-test) | Every module works together: consent, rights, erasure, legal holds, breaches, each law, cyber security, the portal, the worker and the audit trail | under a minute |
| [Browser and accessibility tests](#browser-and-accessibility-tests) | The DPO console and the privacy portal work in a real browser and meet WCAG 2.1 AA | about 20 seconds |
| [Monitoring](#monitoring) | Prometheus scrapes every API replica and Grafana shows the compliance scores | a minute |
| [Load](#load) | How many requests your hardware takes | a few minutes |

Each check creates fictitious data in a tenant made for testing. Use a new tenant each time: the audit log is append-only, so test data can't be deleted afterwards.

## One command in Docker

To test a checkout or a published image on your own computer, with nothing to set up by hand:

```bash
pip install cryptography            # once
python scripts/e2e_docker.py        # add --browser for the browser tests, --monitoring for Prometheus and Grafana
```

It works the same on Linux, macOS and Windows (PowerShell with Docker Desktop). It builds the image from the Dockerfile, then copies `deploy/` to a temporary folder with a test `.env` (fresh random keys and passwords) and a self-signed certificate. It starts the production Compose file as the project `dpdp-e2e`: PostgreSQL, migrations, 2 API replicas, the worker and the nginx TLS 1.3 proxy on `https://localhost:8443`. Then it creates a test tenant, runs the journey test below through the proxy, and removes the containers and their volumes. Your own `.env` and certificates are not touched.

```text
12/12 steps passed in 22s, 110 API calls, slowest 96 ms (POST /v1/purposes)

Docker end-to-end: image dpdp:e2e, https://localhost:8443, journey 12/12 passed, browser tests passed
```

| Option | Use |
| --- | --- |
| `--image ghcr.io/dramitsinghindia/dpdp:1.5` | Test a published image instead of building one |
| `--browser` | Also run the browser and accessibility tests. Needs Node.js 20, `npm ci` and `npx playwright install chromium` in `web/`, and `pip install -e .` |
| `--monitoring` | Also start Prometheus and Grafana |
| `--keep` | Leave everything running afterwards, so you can look around in the console. The command to stop it is printed |
| `--https-port 9443` | If port 8443 is taken |
| `--ca proxy-ca.crt` | Behind a TLS-inspecting proxy, so the image build can download packages |

## Before you start

You need the server's address, a certificate to trust (or `--insecure` for a self-signed test install), and an admin key for a new, empty tenant. Create the tenant on the server:

```bash
cd /opt/dpdp            # where the Compose file and .env live (the Ansible default)
docker compose -f docker-compose.prod.yml exec -e DPDP_OWNER_DSN=postgresql://postgres:<postgres password>@<db host>/dpdp \
  api python scripts/bootstrap.py --slug e2e-$(date +%m%d) --name "E2E Test Pvt Ltd" --dpo-email dpo@example.com
```

It prints the tenant's slug and an `admin_api_key`. The tests need Python 3.11 or later on the machine you run them from, and a copy of the repository.

### Reading sign-in codes

The portal steps sign in with a one-time code. On a test install without SMTP or an SMS gateway, the platform writes each message to a file outbox (`DPDP_OUTBOX_DIR`) inside the API containers. Give the tests a command that prints those files, oldest first:

```bash
cat > otp.sh <<'EOF'
cd /opt/dpdp
for c in $(docker compose -f docker-compose.prod.yml ps -q api); do
  docker exec $c sh -c 'for f in /tmp/dpdp-outbox/*.json; do [ -f "$f" ] && echo "$(basename $f) $(cat $f)"; done'
done | sort | cut -d' ' -f2-
EOF
```

Run the tests on the server itself, or change the command to reach it over SSH. If the install sends real email, skip the portal step: leave out `--otp-cmd`.

## Journey test

```bash
python scripts/e2e_journey.py --base https://privacy.example.in --api-key <admin key> --slug <slug> \
  --cacert tls.crt --otp-cmd "sh otp.sh" --report journey.json
```

It prints one line for each step and ends with a summary. The exit code is the number of failed steps, so you can use it in a pipeline.

```text
PASS  setup          0.2s  69 notice items, RoPA has 6 purposes
PASS  consent        0.1s  4 artifacts in the chain, 8 events waiting for subscribers
PASS  rights         0.1s  access closed, correction (clock pause refused under DPDP), GRV-2026-7B54E00E, GDPR request extended to 2027-03-23
PASS  erasure        0.1s  cascade partially_completed, request partially_fulfilled, billing kept under CGST Act s.36
PASS  legal hold     0.1s  blocked as 'on_hold', then 'running' after release
PASS  breach         0.1s  DRILL-2026-09E273: 2 people notified after DPO approval, Board intimation drafted
PASS  laws           0.1s  GPC honoured, CCPA due in 45 days, CERT-In report due 13:21 UTC
PASS  security       0.0s  gaps: cert_in 3, it_act_70 15
PASS  portal         0.3s  signed in with a one-time code, withdrew and re-granted, raised a grievance
PASS  worker        15.0s  worker fired the 72-hour reminders for DRILL-2026-DD7A50
PASS  overview       0.0s  overall 47%, dpdp 89%, gdpr 100%, ccpa 100%, cert_in 25%, it_act_70 12%; 0 overdue, 0 due in 14 days
PASS  audit          0.1s  chain valid over 87 events; signed export verified independently against the pinned key

12/12 steps passed in 16s, 109 API calls, slowest 32 ms (POST /v1/notices)
```

What each step checks:

| Step | Checks |
| --- | --- |
| setup | Turns on DPDP, GDPR, CCPA, CERT-In and IT Act s.70; adds purposes, a notice in all 22 scheduled languages and English, systems, a processor, data assets and a statutory retention rule; the public notice URL works without a key |
| consent | Recording, the signed receipt, allow and deny decisions, legitimate use, batch checks, point-in-time checks, withdrawal reaching every downstream system, their halt acknowledgements, the per-person hash chain |
| rights | An access request and its report (which names the processor); a request can't close while tasks are open; DPDP refuses to pause the clock; grievance references; a GDPR extension adds two months |
| erasure | An erasure request plans one task per system and processor, keeps invoices under the CGST Act, withdraws consent at once, and closes when every system sends its receipt |
| legal hold | A hold on a person stops erasure everywhere, processors included, and releasing it restarts the erasure |
| breach | The 72-hour clock, matching affected people, maker-checker: the notice to people can't go out until a second key with `breach:approve` approves it; the Board intimation; the evidence pack |
| laws | Global Privacy Control opts a person out of sharing, CCPA's 45-day deadline, CERT-In's 6-hour report and the facts it needs |
| security | A protected system under IT Act s.70, its authorised people, their yearly review, evidence of security activities |
| portal | A person signs in with a one-time code (an unknown address gets the same answer), sees their choices, withdraws and grants consent, and raises a grievance |
| worker | The background worker fires the breach deadline timers by itself. Allow up to two of its passes (`--worker-wait`, default 120 seconds) |
| overview | Scores for every enabled law, with the gaps the test leaves on purpose (some security roles are empty) |
| audit | The audit hash chain verifies, the PDF export is a PDF, and the signed JSON export verifies with `scripts/verify_audit_export.py` against the platform's public key (needs the `cryptography` package) |

Run a few steps again with `--only portal,worker` (setup always runs, so use another new tenant).

## Browser and accessibility tests

The same Playwright tests that run in CI can target a deployed server. They need Node.js 20 or later and a second new tenant:

```bash
cd web && npm ci && npx playwright install chromium
E2E_BASE_URL=https://privacy.example.in E2E_API_KEY=<admin key> E2E_SLUG=<slug> E2E_CACERT=../tls.crt \
E2E_OTP_CMD="sh ../otp.sh" npx playwright test
```

Add `E2E_INSECURE=1` for a self-signed certificate. The tests fill the tenant with demo data across every law, then check the compliance overview, rights requests, recording a cyber incident with its CERT-In and NCIIPC duties, five console pages against WCAG 2.1 A and AA with axe-core, and a full portal visit.

## Monitoring

If you turned on the monitoring profile:

1. In Prometheus, *Status → Targets* lists every API replica and the PostgreSQL exporter as `UP`.
2. In Grafana, *DPDP → Executive compliance* shows a score for each law of the test tenant, matching the journey's `overview` line.
3. `dpdp_audit_chain_valid` is 1 for the tenant.

## Load

`scripts/loadtest.py` (see [Operations](../operations.md#load-test)) measures consent checks and writes on your hardware. Run it from inside the Docker network to measure the platform, or through the proxy to include TLS and the proxy's limit of 50 requests a second per client IP address. The [Scaling](scaling.md) page has one set of results to compare with.

## What these tests found

The first runs of the journey and load tests against the production Compose stack found three problems, fixed in 1.5.1 with a regression test each:

- **Legal holds did not reach processors.** A hold on a person stopped erasure in your own systems, but the erasure request still went to processors holding a copy.
- **Late breach reports raised no deadline alert.** An incident recorded after its deadline had passed got no reminder at all, so it was never flagged as overdue.
- **Busy servers could stop answering writes.** Each write looked up the tenant's encryption key on a second database connection from the same pool. With ten or more writes at once in one process, every connection was held by a request waiting for another, and writes timed out after 30 seconds. Keys are now cached and looked up on a pool of their own.
