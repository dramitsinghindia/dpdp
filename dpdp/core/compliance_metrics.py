"""Compliance gauges for Prometheus: the same numbers as the console's compliance overview, per tenant, so Grafana
can chart them over time and Prometheus can alert on missed deadlines.

Only counts and scores leave the database, labelled with the tenant slug and the law code; never a name, contact,
reference number or any other personal data. They are computed on scrape and cached for
DPDP_METRICS_COMPLIANCE_TTL seconds (default 60), so several API replicas and a 15-second scrape interval do not
multiply the work. Set DPDP_METRICS_COMPLIANCE=0 to turn them off.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from datetime import UTC, datetime

log = logging.getLogger("dpdp.metrics")

_lock = threading.Lock()
_cache: tuple[float, list[str]] = (0.0, [])

HELP = {
    "dpdp_compliance_score": ("gauge", "Share of checks passing for a law, 0-100 (as on the compliance overview)."),
    "dpdp_compliance_overall_score": ("gauge", "Share of checks passing across every enabled law, 0-100."),
    "dpdp_compliance_checks_failing": ("gauge", "Checks failing for a law."),
    "dpdp_rights_requests_open": ("gauge", "Open rights requests and grievances."),
    "dpdp_rights_requests_overdue": ("gauge", "Open rights requests past their due date (paused requests excluded)."),
    "dpdp_rights_requests_due_7d": ("gauge", "Open rights requests falling due in the next 7 days."),
    "dpdp_breach_incidents_open": ("gauge", "Breach incidents not yet closed (drills excluded)."),
    "dpdp_breach_duties_open": ("gauge", "Open notification duties by law and recipient (drills excluded)."),
    "dpdp_breach_duties_overdue": ("gauge", "Open notification duties past their deadline."),
    "dpdp_breach_duty_next_due_seconds": ("gauge", "Seconds until the earliest open duty for a law falls due (negative when late)."),
    "dpdp_consent_events_total": ("counter", "Consent ledger entries by status (granted, denied, withdrawn, expired)."),
    "dpdp_timers_overdue": ("gauge", "Scheduled timers more than 5 minutes past their fire time: the worker is behind or stopped."),
    "dpdp_outbox_unpublished": ("gauge", "Events waiting for the worker to publish."),
    "dpdp_webhook_deliveries": ("gauge", "Webhook deliveries by status (pending, failed, dead)."),
    "dpdp_audit_chain_valid": ("gauge", "1 if the audit hash chain verifies since the last signed checkpoint, else 0."),
    "dpdp_audit_checkpoint_age_seconds": ("gauge", "Seconds since the last signed audit checkpoint."),
    "dpdp_compliance_metrics_errors": ("gauge", "Tenants whose compliance metrics could not be computed on the last pass."),
}


def enabled() -> bool:
    return os.environ.get("DPDP_METRICS_COMPLIANCE", "1") != "0"


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _tenant_samples(cur, tid) -> list[tuple[str, dict, float]]:
    from dpdp.core import audit
    from dpdp.modules.compliance import overview_data
    now = datetime.now(UTC)
    slug = cur.execute("SELECT slug FROM core.tenants WHERE tenant_id=%s", (tid,)).fetchone()["slug"]
    out: list[tuple[str, dict, float]] = []
    add = lambda name, value, **labels: out.append((name, {"tenant": slug, **labels}, float(value or 0)))  # noqa: E731

    ov = overview_data(cur, tid)
    add("dpdp_compliance_overall_score", ov["overall"])
    for law in ov["laws"]:
        add("dpdp_compliance_score", law["score"], regime=law["regime"], kind=law["kind"])
        add("dpdp_compliance_checks_failing", len(law["failing"]), regime=law["regime"])

    for r in cur.execute("""SELECT regime, count(*) AS open,
                                   count(*) FILTER (WHERE due_at < now() AND paused_at IS NULL) AS overdue,
                                   count(*) FILTER (WHERE due_at >= now() AND due_at < now() + interval '7 days'
                                                    AND paused_at IS NULL) AS soon
                            FROM rights.requests WHERE tenant_id=%s AND closed_at IS NULL GROUP BY regime""", (tid,)):
        add("dpdp_rights_requests_open", r["open"], regime=r["regime"])
        add("dpdp_rights_requests_overdue", r["overdue"], regime=r["regime"])
        add("dpdp_rights_requests_due_7d", r["soon"], regime=r["regime"])

    add("dpdp_breach_incidents_open", cur.execute(
        "SELECT count(*) AS n FROM breach.incidents WHERE tenant_id=%s AND NOT is_drill AND status <> 'closed'",
        (tid,)).fetchone()["n"])
    for r in cur.execute("""SELECT o.regime, o.recipient, count(*) AS open,
                                   count(*) FILTER (WHERE o.due_at < now()) AS overdue, min(o.due_at) AS next_due
                            FROM breach.obligations o JOIN breach.incidents i USING (incident_id)
                            WHERE o.tenant_id=%s AND o.status='open' AND NOT i.is_drill
                            GROUP BY o.regime, o.recipient""", (tid,)):
        add("dpdp_breach_duties_open", r["open"], regime=r["regime"], recipient=r["recipient"])
        add("dpdp_breach_duties_overdue", r["overdue"], regime=r["regime"], recipient=r["recipient"])
        if r["next_due"]:
            add("dpdp_breach_duty_next_due_seconds", (r["next_due"] - now).total_seconds(),
                regime=r["regime"], recipient=r["recipient"])

    for r in cur.execute("""SELECT status::text AS status, count(*) AS n FROM consent.consent_artifacts
                            WHERE tenant_id=%s GROUP BY 1""", (tid,)):
        add("dpdp_consent_events_total", r["n"], status=r["status"])

    add("dpdp_timers_overdue", cur.execute("""SELECT count(*) AS n FROM core.timers WHERE tenant_id=%s
                                              AND status='scheduled' AND fire_at < now() - interval '5 minutes'""",
                                           (tid,)).fetchone()["n"])
    add("dpdp_outbox_unpublished", cur.execute(
        "SELECT count(*) AS n FROM core.outbox WHERE tenant_id=%s AND published_at IS NULL", (tid,)).fetchone()["n"])
    counts = {r["status"]: r["n"] for r in cur.execute(
        """SELECT status, count(*) AS n FROM core.deliveries WHERE tenant_id=%s AND status <> 'delivered'
           GROUP BY status""", (tid,))}
    for status in ("pending", "failed", "dead"):
        add("dpdp_webhook_deliveries", counts.get(status, 0), status=status)

    cp = cur.execute("SELECT max(to_seq) AS seq, max(created_at) AS at FROM audit.checkpoints WHERE tenant_id=%s",
                     (tid,)).fetchone()
    add("dpdp_audit_chain_valid", 1 if audit.verify_chain(cur, tid, from_seq=(cp["seq"] or 0) + 1)["valid"] else 0)
    if cp["at"]:
        add("dpdp_audit_checkpoint_age_seconds", (now - cp["at"]).total_seconds())
    return out


def collect() -> list[str]:
    """Prometheus text lines for every active tenant, cached."""
    global _cache
    ttl = float(os.environ.get("DPDP_METRICS_COMPLIANCE_TTL", "60"))
    with _lock:
        if _cache[1] and time.monotonic() - _cache[0] < ttl:
            return _cache[1]
        from dpdp.core import db
        samples: list[tuple[str, dict, float]] = []
        errors = 0
        with db.unscoped() as cur:
            tids = [r["t"] for r in cur.execute("SELECT core.active_tenant_ids() AS t")]
        for tid in tids:
            try:
                with db.tx(tid, "metrics") as cur:
                    samples += _tenant_samples(cur, tid)
            except Exception:  # noqa: BLE001 - one tenant must not blank the others
                log.exception("compliance metrics failed for tenant %s", tid)
                errors += 1
        samples.append(("dpdp_compliance_metrics_errors", {}, float(errors)))
        lines: list[str] = []
        for name, (kind, text) in HELP.items():
            rows = [s for s in samples if s[0] == name]
            if not rows:
                continue
            lines += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
            for _, labels, value in rows:
                lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
                v = int(value) if value == int(value) else round(value, 3)
                lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")
        _cache = (time.monotonic(), lines)
        return lines


def reset_cache() -> None:
    global _cache
    with _lock:
        _cache = (0.0, [])
