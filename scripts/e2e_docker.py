#!/usr/bin/env python3
"""One command to test the platform end to end in Docker, the way it runs in production. Works on Linux, macOS and
Windows (Docker Desktop), from a copy of the repository.

    python scripts/e2e_docker.py                 # build the image from this checkout, test, then remove everything
    python scripts/e2e_docker.py --browser       # also run the browser and accessibility tests (needs Node.js 20)
    python scripts/e2e_docker.py --image ghcr.io/dramitsinghindia/dpdp:1.5 --keep   # test a published image, leave it running

What it does:
  1. Builds the image from the Dockerfile (or uses --image).
  2. Copies deploy/ to a temporary folder and writes a test .env with fresh random keys and passwords, and a
     self-signed certificate for localhost. Your own deploy/compose/.env and certificates are never read or changed.
  3. Starts the production Compose file as project "dpdp-e2e": PostgreSQL, migrations, 2 API replicas, the worker
     and the nginx TLS 1.3 proxy on https://localhost:8443 (plus Prometheus and Grafana with --monitoring).
  4. Creates a new test tenant and runs scripts/e2e_journey.py through the proxy, reading sign-in codes from the
     API containers' file outbox.
  5. With --browser, creates a second tenant and runs the Playwright tests in web/ against the same containers.
  6. Stops the containers and deletes their volumes, unless --keep.

Needs Docker with Compose v2, Python 3.11+ and the `cryptography` package (pip install cryptography). --browser also
needs `pip install -e .` and `npm ci` in web/. Exit code 0 when everything passed.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import secrets
import shutil
import subprocess  # nosec B404 - runs docker, npm and Python with fixed arguments
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "dpdp-e2e"


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=True, **kw)  # noqa: S603  # nosec B603


def print_outbox(project: str) -> int:
    """Print every message in the API containers' file outbox, oldest first (used as the journey's --otp-cmd)."""
    ids = subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={project}",  # noqa: S603, S607
                          "--filter", "label=com.docker.compose.service=api"], capture_output=True, text=True, check=True).stdout.split()
    lines = []
    for cid in ids:
        out = subprocess.run(["docker", "exec", cid, "sh", "-c",  # noqa: S603, S607  # nosec B603 B607
                              'for f in /tmp/dpdp-outbox/*.json; do [ -f "$f" ] && echo "$(basename $f) $(cat $f)"; done'],
                             capture_output=True, text=True).stdout
        lines += [ln for ln in out.splitlines() if ln.strip()]
    for ln in sorted(lines):
        print(ln.split(" ", 1)[1])
    return 0


def self_signed(tls: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    tls.mkdir(parents=True, exist_ok=True)
    (tls / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tls / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))


def wait_healthy(url: str, cafile: str, seconds: int = 240) -> None:
    import ssl
    ctx = ssl.create_default_context(cafile=cafile)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=5) as r:  # noqa: S310  # nosec B310
                if r.status == 200:
                    return
        except Exception:  # noqa: BLE001,S110  # nosec B110 - still starting
            pass
        time.sleep(3)
    raise SystemExit(f"{url} did not become healthy in {seconds}s; see: docker compose -p {PROJECT} logs")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", help="test this image instead of building one from the checkout")
    ap.add_argument("--build-arg", action="append", default=[], help="passed to docker build (e.g. BASE_IMAGE=...)")
    ap.add_argument("--ca", help="CA certificate of a TLS-inspecting proxy, passed to docker build as the 'ca' secret")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--monitoring", action="store_true", help="also start Prometheus and Grafana")
    ap.add_argument("--browser", action="store_true", help="also run the Playwright browser tests")
    ap.add_argument("--keep", action="store_true", help="leave the containers running afterwards")
    ap.add_argument("--print-outbox", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.print_outbox:
        return print_outbox(PROJECT)

    image = a.image or "dpdp:e2e"
    if not a.image:
        extra = sum((["--build-arg", b] for b in a.build_arg), []) + (["--secret", f"id=ca,src={a.ca}"] if a.ca else [])
        run(["docker", "build", "-t", image, *extra, str(ROOT)])
    work = Path(tempfile.mkdtemp(prefix="dpdp-e2e-"))
    # the Compose file mounts monitoring files from ../helm, so copy the whole deploy folder
    shutil.copytree(ROOT / "deploy", work / "deploy", ignore=shutil.ignore_patterns(".env", "collections", "*.retry"))
    compose_dir = work / "deploy" / "compose"
    shutil.rmtree(compose_dir / "tls", ignore_errors=True)
    self_signed(compose_dir / "tls")
    pg_pw, app_pw = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    env = {"DPDP_IMAGE": image, "DPDP_HOSTNAME": "localhost", "DPDP_PUBLIC_BASE_URL": f"https://localhost:{a.https_port}",
           "DPDP_DB_HOST": "postgres", "POSTGRES_PASSWORD": pg_pw, "DPDP_APP_PASSWORD": app_pw, "DPDP_KMS_PROVIDER": "env",
           "DPDP_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(), "DPDP_SIGNING_SEED": base64.b64encode(os.urandom(32)).decode(),
           "API_REPLICAS": "2", "API_WORKERS": "2", "WORKER_REPLICAS": "1", "HTTPS_PORT": str(a.https_port),
           "HTTP_PORT": str(a.http_port), "PG_SHARED_BUFFERS": "256MB", "GRAFANA_ADMIN_PASSWORD": secrets.token_urlsafe(12)}
    (compose_dir / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    dc = ["docker", "compose", "-p", PROJECT, "-f", str(compose_dir / "docker-compose.prod.yml"), "--profile", "db"]
    if a.monitoring:
        dc += ["--profile", "monitoring"]
    cert = str(compose_dir / "tls" / "tls.crt")
    base = f"https://localhost:{a.https_port}"
    failed = 1
    try:
        run([*dc, "up", "-d"], cwd=compose_dir)
        wait_healthy(base + "/healthz", cert)
        owner = f"postgresql://postgres:{pg_pw}@postgres/dpdp"

        def tenant(slug: str) -> str:
            out = run([*dc, "exec", "-T", "-e", f"DPDP_OWNER_DSN={owner}", "api", "python", "scripts/bootstrap.py", "--slug", slug,
                       "--name", f"{slug} test tenant", "--dpo-email", f"dpo@{slug}.example"],
                      cwd=compose_dir, capture_output=True, text=True).stdout
            return next(ln.split("=", 1)[1] for ln in out.splitlines() if ln.startswith("admin_api_key="))

        otp_cmd = f'"{sys.executable}" "{Path(__file__).resolve()}" --print-outbox'
        slug = f"journey{secrets.token_hex(3)}"
        report = work / "journey.json"
        failed = subprocess.run([sys.executable, str(ROOT / "scripts" / "e2e_journey.py"), "--base", base,  # noqa: S603  # nosec B603
                                 "--api-key", tenant(slug), "--slug", slug, "--cacert", cert, "--otp-cmd", otp_cmd,
                                 "--report", str(report)]).returncode
        if a.browser:
            ui = f"browser{secrets.token_hex(3)}"
            npx = shutil.which("npx") or "npx"
            b = subprocess.run([npx, "playwright", "test"], cwd=ROOT / "web",  # noqa: S603  # nosec B603
                               env={**os.environ, "E2E_BASE_URL": base, "E2E_API_KEY": tenant(ui), "E2E_SLUG": ui,
                                    "E2E_CACERT": cert, "E2E_INSECURE": "1", "E2E_OTP_CMD": otp_cmd})
            failed += b.returncode != 0
        summary = json.loads(report.read_text()) if report.exists() else {}
        print(f"\nDocker end-to-end: image {image}, {base}, journey "
              f"{sum(r['status'] == 'PASS' for r in summary.get('results', []))}/{len(summary.get('results', []))} passed"
              + (", browser tests " + ("failed" if failed else "passed") if a.browser else ""))
    finally:
        if a.keep:
            print(f"\nLeft running. Console: {base}/ui/console   Stop with:\n  docker compose -p {PROJECT} "
                  f"-f \"{compose_dir / 'docker-compose.prod.yml'}\" --profile db --profile monitoring down -v")
        else:
            subprocess.run([*dc, "--profile", "monitoring", "down", "-v"], cwd=compose_dir)  # noqa: S603  # nosec B603
            shutil.rmtree(work, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
