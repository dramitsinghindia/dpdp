"""Background worker: durable timers, inactivity sweeps, webhook delivery, audit checkpoints,
age-of-majority transitions. Run one or more replicas; row locks (SKIP LOCKED) keep them apart.

    python -m dpdp.worker            # loop forever
    python -m dpdp.worker --once     # one pass (cron / tests)
"""
from __future__ import annotations

import argparse
import json
import logging
import time
import urllib.error
from datetime import UTC, datetime, timedelta

from dpdp.core import audit, channels, crypto, db, events, housekeeping, net, worm
from dpdp.modules import breach, consent, governance, lifecycle, rights

log = logging.getLogger("dpdp.worker")
MAJORITY_GRACE = timedelta(days=30)


def tenants() -> list:
    with db.unscoped() as cur:
        return [r["t"] for r in cur.execute("SELECT core.active_tenant_ids() AS t")]


def run_timers(tid, now: datetime) -> int:
    n = 0
    with db.tx(tid, "worker") as cur:
        for t in events.due_timers(cur, tid, now):
            kind, ref = t["kind"], t["ref_id"]
            try:
                with cur.connection.transaction():  # savepoint: one bad timer must not block the rest
                    if kind == "erasure.execute":
                        lifecycle.fire_erasure_timer(cur, tid, ref)
                    elif kind == "dsar.sla":
                        rights.fire_sla(cur, tid, ref, t["payload"].get("mark", "breached"))
                    elif kind == "breach.reminder":
                        breach.fire_reminder(cur, tid, ref, int(t["payload"].get("hours_left", 0)))
                    elif kind == "breach.duty":
                        breach.fire_duty(cur, tid, ref, int(t["payload"].get("hours_left", 0)))
                    elif kind == "majority.lapse":
                        _lapse_guardian_consents(cur, tid, t["payload"]["principal_token"])
                    elif kind == "sdf.audit":
                        governance.fire_sdf_reminder(cur, tid, ref, int(t["payload"].get("days_left", 0)))
                    else:
                        log.warning("unknown timer kind %s (%s)", kind, t["timer_id"])
                    events.mark_fired(cur, t["timer_id"])
                    n += 1
            except Exception:  # noqa: BLE001
                log.exception("timer %s (%s) failed; it will be retried", t["timer_id"], kind)
    return n


def _lapse_guardian_consents(cur, tid, token: str) -> None:
    """Guardian-given consents expire after the grace period unless the now-adult principal re-consented."""
    rows = cur.execute("""SELECT p.* FROM consent.consent_state s JOIN consent.consent_artifacts a USING (artifact_id)
                          JOIN consent.purposes p ON p.purpose_id = s.purpose_id
                          WHERE s.tenant_id=%s AND s.principal_token=%s AND s.status='granted' AND a.source='guardian'""",
                       (tid, token)).fetchall()
    for p in rows:
        consent.append_artifact(cur, tid, principal_token=token, purpose=p, status="expired", locale="en-IN",
                                source="system", captured_via="majority_job", occurred_at=datetime.now(UTC),
                                actor="worker")


def run_majority(tid, now: datetime) -> int:
    with db.tx(tid, "worker") as cur:
        rows = cur.execute("""UPDATE identity.principals SET is_minor=false,
                                     guardian_state = CASE WHEN disability_guardianship THEN guardian_state ELSE 'not_required' END
                              WHERE tenant_id=%s AND is_minor AND date_of_birth IS NOT NULL
                                AND date_of_birth + interval '18 years' <= %s::date
                              RETURNING principal_token""", (tid, now)).fetchall()
        for r in rows:
            events.schedule(cur, tid, "majority.lapse", _uuid_for(r["principal_token"]), now + MAJORITY_GRACE,
                            {"principal_token": r["principal_token"]})
            events.emit(cur, tid, "consent.v1", "principal.reached_majority", r["principal_token"],
                        {"principal_token": r["principal_token"], "reconsent_by": (now + MAJORITY_GRACE).isoformat()})
            audit.record(cur, tid, actor_type="system", actor_id="worker", action="principal.reached_majority",
                         resource=f"principal:{r['principal_token']}")
    return len(rows)


def _uuid_for(token: str):
    import uuid
    return uuid.uuid5(uuid.NAMESPACE_URL, f"dpdp:{token}")


def run_sweeps(tid, now: datetime) -> dict:
    with db.tx(tid, "worker") as cur:
        started = lifecycle.sweep_inactivity(cur, tid, now)
        overdue = lifecycle.overdue_tasks(cur, tid)
    return {"inactivity_notices": started, "overdue_erasure_tasks": overdue}


def _post(url: str, body: bytes, headers: dict) -> None:
    with net.request(url, method="POST", data=body, headers={"Content-Type": "application/json", **headers},
                     enforce_allowlist=True, require_https=None) as resp:
        if resp.status >= 300:
            raise urllib.error.HTTPError(url, resp.status, "non-2xx", resp.headers, None)


def run_deliveries(tid, now: datetime, sender=_post) -> dict:
    sent = failed = 0
    with db.tx(tid, "worker") as cur:
        rows = cur.execute("""SELECT d.*, s.webhook_url, s.signing_secret, s.code, o.payload, o.created_at AS event_created_at
                              FROM core.deliveries d JOIN core.subscribers s USING (subscriber_id)
                              JOIN core.outbox o USING (event_id)
                              WHERE d.tenant_id=%s AND d.status IN ('pending','failed') AND d.next_attempt_at <= %s
                              ORDER BY o.created_at LIMIT 200 FOR UPDATE OF d SKIP LOCKED""", (tid, now)).fetchall()
        for d in rows:
            if not d["webhook_url"]:
                continue  # pull-based consumer reads /v1/admin/deliveries
            body = crypto.canonical_json(d["payload"])
            ts = now.isoformat()
            try:
                sender(d["webhook_url"], body, {"X-DPDP-Timestamp": ts, "X-DPDP-Event-Id": str(d["event_id"]),
                                                "X-DPDP-Signature": crypto.hmac_signature(bytes(d["signing_secret"]), ts, body)})
                cur.execute("UPDATE core.deliveries SET status='delivered', delivered_at=now(), attempts=attempts+1 WHERE delivery_id=%s",
                            (d["delivery_id"],))
                sent += 1
            except Exception as e:  # noqa: BLE001
                attempts = d["attempts"] + 1
                # give up after 24 hours of retries (and at least 10 attempts); the DPO console lists dead deliveries
                dead = now - d["event_created_at"] > timedelta(hours=24) and attempts >= 10
                cur.execute("""UPDATE core.deliveries SET status=%s, attempts=%s, last_error=%s, next_attempt_at=%s
                               WHERE delivery_id=%s""",
                            ("dead" if dead else "failed", attempts, str(e)[:500], now + events.backoff(attempts),
                             d["delivery_id"]))
                failed += 1
        cur.execute("UPDATE core.outbox SET published_at=now() WHERE tenant_id=%s AND published_at IS NULL", (tid,))
    return {"delivered": sent, "failed": failed}


def run_checkpoint(tid) -> dict | None:
    with db.tx(tid, "worker") as cur:
        cp = audit.checkpoint(cur, tid)
        if cp and worm.enabled():
            cp["worm"] = worm.export_checkpoint(cur, tid, cp)
        return cp


def run_sdf(tid, now: datetime) -> str | None:
    with db.tx(tid, "worker") as cur:
        c = governance.ensure_sdf_cycle(cur, tid, now.date())
        return str(c["cycle_id"]) if c else None


def run_notifications(tid, now: datetime) -> dict:
    with db.tx(tid, "worker") as cur:
        return channels.drain(cur, tid, now)


def run_ntp(tid, now: datetime) -> str | None:
    """CERT-In Directions (i): check the clock daily when DPDP_NTP_CHECK=1 and the cert_in pack is on."""
    import os

    from dpdp import regimes
    from dpdp.config import settings
    from dpdp.modules import security
    if os.environ.get("DPDP_NTP_CHECK") != "1":
        return None
    with db.tx(tid, "worker") as cur:
        if "cert_in" not in regimes.for_tenant(cur, tid):
            return None
        last = cur.execute("""SELECT max(recorded_at) AS at FROM security.activities WHERE tenant_id=%s
                              AND activity='ntp_check'""", (tid,)).fetchone()["at"]
        if last and now - last < timedelta(hours=23):
            return None
        return security.ntp_check(cur, tid, settings().ntp_servers)["outcome"]


def run_once(now: datetime | None = None, checkpoint: bool = True, sender=_post) -> dict:
    now = now or datetime.now(UTC)
    report = {}
    for tid in tenants():
        try:  # one tenant's failure must not stop the others
            r = {"timers": run_timers(tid, now), "majority": run_majority(tid, now), **run_sweeps(tid, now),
                 **run_deliveries(tid, now, sender), **run_notifications(tid, now), "sdf_cycle": run_sdf(tid, now)}
            if checkpoint:  # hourly by default
                r["checkpoint"] = run_checkpoint(tid)
                with db.tx(tid, "worker") as cur:
                    r["housekeeping"] = housekeeping.run(cur, tid, now)
                r["ntp"] = run_ntp(tid, now)
        except Exception as e:  # noqa: BLE001
            log.exception("worker pass failed for tenant %s", tid)
            r = {"error": str(e)[:300]}
        report[str(tid)] = r
    return report


def main() -> None:
    from dpdp.core import observability
    observability.configure_logging()
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--checkpoint-every", type=int, default=3600)
    args = ap.parse_args()
    if args.once:
        try:
            print(json.dumps(run_once(), default=str, indent=2))
        finally:
            db.close_pool()
        return
    last_cp = 0.0
    while True:
        try:
            do_cp = time.time() - last_cp >= args.checkpoint_every
            report = run_once(checkpoint=do_cp)
            if do_cp:
                last_cp = time.time()
            log.info("pass complete %s", json.dumps(report, default=str))
        except Exception:  # noqa: BLE001
            log.exception("worker pass failed")
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
