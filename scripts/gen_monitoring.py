#!/usr/bin/env python3
"""Generate the Grafana dashboards in deploy/helm/dpdp-platform/files/monitoring/grafana/dashboards.

    python scripts/gen_monitoring.py            # write the JSON files
    python scripts/gen_monitoring.py --check    # fail if they are out of date (CI)

The chart folder holds the only copy: the Helm chart reads it with .Files.Get and Docker Compose mounts it.
Every panel reads from Prometheus. Compliance gauges are exported once per API replica, so they are folded with
max by (...). Series colours follow a fixed categorical order; scores use status colours with a text label.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "deploy/helm/dpdp-platform/files/monitoring/grafana/dashboards"
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
GOOD, WARN, BAD = "#1e7d4f", "#d28e05", "#b3261e"
DS = {"type": "prometheus", "uid": "${datasource}"}
TENANT = 'tenant=~"$tenant"'


class Board:
    def __init__(self, uid: str, title: str, description: str, tenant_var: bool = True):
        self.uid, self.title, self.description, self.tenant_var = uid, title, description, tenant_var
        self.panels: list[dict] = []
        self.y = 0
        self.x = 0
        self.row_h = 0
        self.next_id = 1

    def row(self, title: str) -> None:
        self._newline()
        self.panels.append({"type": "row", "title": title, "id": self._id(), "collapsed": False,
                            "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        self.y += 1

    def _newline(self) -> None:
        if self.x:
            self.y += self.row_h
            self.x, self.row_h = 0, 0

    def _id(self) -> int:
        self.next_id += 1
        return self.next_id - 1

    def add(self, panel: dict, w: int, h: int) -> None:
        if self.x + w > 24:
            self._newline()
        panel.update(id=self._id(), datasource=DS, gridPos={"x": self.x, "y": self.y, "w": w, "h": h})
        self.panels.append(panel)
        self.x += w
        self.row_h = max(self.row_h, h)

    def json(self) -> dict:
        templating = [{"name": "datasource", "type": "datasource", "query": "prometheus", "label": "Data source",
                       "current": {}, "hide": 0}]
        if self.tenant_var:
            templating.append({"name": "tenant", "label": "Tenant", "type": "query", "datasource": DS,
                               "query": {"query": "label_values(dpdp_compliance_overall_score, tenant)",
                                         "refId": "tenants"},
                               "definition": "label_values(dpdp_compliance_overall_score, tenant)",
                               "includeAll": True, "multi": True, "allValue": ".*", "refresh": 2, "sort": 1,
                               "current": {"selected": True, "text": ["All"], "value": ["$__all"]}})
        return {"uid": self.uid, "title": self.title, "description": self.description, "editable": True,
                "tags": ["dpdp"], "timezone": "browser", "schemaVersion": 39, "version": 1, "refresh": "1m",
                "time": {"from": "now-7d" if self.tenant_var else "now-6h", "to": "now"},
                "graphTooltip": 1, "fiscalYearStartMonth": 0, "liveNow": False,
                "templating": {"list": templating}, "annotations": {"list": []},
                "links": [{"title": "DPDP dashboards", "type": "dashboards", "tags": ["dpdp"], "asDropdown": True}],
                "panels": self.panels}


def target(expr: str, legend: str = "", ref: str = "A", instant: bool = False) -> dict:
    t = {"datasource": DS, "expr": expr, "legendFormat": legend or "__auto", "refId": ref}
    if instant:
        t.update(instant=True, range=False, format="table")
    return t


def overrides(names: list[str]) -> list[dict]:
    """Fixed colour per named series, in categorical order (colour follows the series, not its rank)."""
    return [{"matcher": {"id": "byName", "options": n},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": SERIES[i % len(SERIES)]}}]}
            for i, n in enumerate(names)]


def timeseries(title: str, targets: list[dict], unit: str = "short", description: str = "", stack: bool = False,
               names: list[str] | None = None, min0: bool = True) -> dict:
    return {"type": "timeseries", "title": title, "description": description, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "min": 0 if min0 else None,
                                         "color": {"mode": "palette-classic"},
                                         "custom": {"lineWidth": 2, "fillOpacity": 10 if stack else 0,
                                                    "showPoints": "never", "spanNulls": True,
                                                    "stacking": {"mode": "normal" if stack else "none"},
                                                    "axisSoftMin": 0, "gradientMode": "none",
                                                    **({"axisSoftMax": 4} if unit == "short" else {})}},
                            "overrides": overrides(names or [])},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def stat(title: str, expr: str, unit: str = "short", thresholds: list[tuple[float | None, str]] | None = None,
         description: str = "", legend: str = "", text_mode: str = "value_and_name") -> dict:
    steps = [{"value": v, "color": c} for v, c in (thresholds or [(None, "text")])]
    return {"type": "stat", "title": title, "description": description, "targets": [target(expr, legend)],
            "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": steps},
                                         "color": {"mode": "thresholds"}, "noValue": "0"}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "value", "graphMode": "none", "textMode": text_mode, "justifyMode": "auto",
                        "orientation": "auto"}}


SCORE_STEPS = [(None, BAD), (70, WARN), (90, GOOD)]
COUNT_BAD = [(None, GOOD), (1, BAD)]


def score_gauge(title: str, expr: str, legend: str) -> dict:
    return {"type": "bargauge", "title": title, "targets": [target(expr, legend)],
            "description": "Share of checks passing. Red below 70, amber 70 to 89, green 90 and above.",
            "fieldConfig": {"defaults": {"unit": "percent", "min": 0, "max": 100, "decimals": 0,
                                         "thresholds": {"mode": "absolute",
                                                        "steps": [{"value": v, "color": c} for v, c in SCORE_STEPS]},
                                         "color": {"mode": "thresholds"}}, "overrides": []},
            "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                        "valueMode": "text", "namePlacement": "left", "sizing": "auto",
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}}


def table(title: str, targets: list[dict], rename: dict[str, str], description: str = "",
          hide: tuple[str, ...] = ("Time",), units: dict[str, str] | None = None) -> dict:
    """Columns appear in the order of `rename`; `units` maps a renamed column to a Grafana unit."""
    return {"type": "table", "title": title, "description": description, "targets": targets,
            "transformations": [{"id": "merge", "options": {}},
                                {"id": "organize", "options": {"excludeByName": {h: True for h in hide},
                                                               "indexByName": {k: i for i, k in enumerate(rename)},
                                                               "renameByName": rename}}],
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}},
                            "overrides": [{"matcher": {"id": "byName", "options": col},
                                           "properties": [{"id": "unit", "value": unit}]}
                                          for col, unit in (units or {}).items()]},
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}}


# ------------------------------------------------------------------ platform health
def platform() -> dict:
    b = Board("dpdp-platform-health", "DPDP · Platform health",
              "API traffic, errors and latency, the worker's queues, and the database.", tenant_var=False)
    b.row("API")
    b.add(stat("API replicas up", 'sum(up{job="dpdp-api"})', thresholds=[(None, BAD), (1, GOOD)], text_mode="value"), 4, 4)
    b.add(stat("Requests per second", 'sum(rate(dpdp_http_requests_total[5m]))', "reqps", text_mode="value"), 5, 4)
    b.add(stat("Server errors (5xx)", 'sum(rate(dpdp_http_requests_total{status=~"5.."}[5m])) '
               '/ clamp_min(sum(rate(dpdp_http_requests_total[5m])), 1e-9)', "percentunit",
               [(None, GOOD), (0.01, WARN), (0.05, BAD)], "Share of requests answered with 5xx over 5 minutes.",
               text_mode="value"), 5, 4)
    b.add(stat("p95 latency", 'histogram_quantile(0.95, sum by (le) (rate(dpdp_http_request_seconds_bucket[5m])))', "s",
               [(None, GOOD), (0.5, WARN), (1.5, BAD)], text_mode="value"), 5, 4)
    b.add(stat("Uptime", 'time() - max(dpdp_process_start_time_seconds)', "s", text_mode="value"), 5, 4)
    names = ["2xx", "3xx", "4xx", "5xx"]
    b.add(timeseries("Requests by status class",
                     [target('sum by (class) (label_replace(rate(dpdp_http_requests_total[5m]), "class", "${1}xx", '
                             '"status", "([0-9]).."))', "{{class}}")], "reqps", stack=True, names=names), 12, 8)
    b.add(timeseries("Latency (p50, p95, p99)",
                     [target(f'histogram_quantile({q}, sum by (le) (rate(dpdp_http_request_seconds_bucket[5m])))',
                             f"p{int(q * 100)}", chr(65 + i)) for i, q in enumerate((0.5, 0.95, 0.99))], "s",
                     names=["p50", "p95", "p99"]), 12, 8)
    b.add(table("Slowest routes (p95, last hour)",
                [target('topk(10, histogram_quantile(0.95, sum by (le, route) '
                        '(rate(dpdp_http_request_seconds_bucket[1h]))))', instant=True),
                 ], {"route": "Route", "Value": "p95 (s)"}), 12, 8)
    b.add(timeseries("Consent decisions at the verify endpoint",
                     [target('sum by (decision) (rate(dpdp_consent_decisions_total[5m]))', "{{decision}}")],
                     "reqps", names=["allow", "deny"],
                     description="Every call to the consent decision point, by outcome."), 12, 8)
    b.row("Worker")
    b.add(timeseries("Worker backlog",
                     [target("sum(max by (tenant) (dpdp_timers_overdue))", "timers overdue (> 5 min)", "A"),
                      target("sum(max by (tenant) (dpdp_outbox_unpublished))", "events not yet published", "B")],
                     description="Both should stay near zero. A rising line means the worker is stopped or behind.",
                     names=["timers overdue (> 5 min)", "events not yet published"]), 12, 8)
    b.add(timeseries("Webhook deliveries waiting or failed",
                     [target("sum by (status) (max by (tenant, status) (dpdp_webhook_deliveries))", "{{status}}")],
                     names=["pending", "failed", "dead"],
                     description="Dead deliveries gave up after every retry: a downstream system missed an event."), 12, 8)
    b.row("Database (postgres_exporter)")
    b.add(stat("PostgreSQL up", "max(pg_up)", thresholds=[(None, BAD), (1, GOOD)], text_mode="value"), 4, 4)
    b.add(stat("Connections", 'sum(pg_stat_database_numbackends{datname="dpdp"})', text_mode="value"), 5, 4)
    b.add(stat("Replication lag", "max(pg_replication_lag_seconds)", "s", [(None, GOOD), (30, WARN), (300, BAD)],
               "Seconds the read replica is behind, when one is configured.", text_mode="value"), 5, 4)
    b.add(stat("Database size", 'sum(pg_database_size_bytes{datname="dpdp"})', "bytes", text_mode="value"), 5, 4)
    b.add(stat("Deadlocks (1h)", 'sum(increase(pg_stat_database_deadlocks{datname="dpdp"}[1h]))',
               thresholds=COUNT_BAD, text_mode="value"), 5, 4)
    b.add(timeseries("Transactions per second",
                     [target('sum(rate(pg_stat_database_xact_commit{datname="dpdp"}[5m]))', "commits", "A"),
                      target('sum(rate(pg_stat_database_xact_rollback{datname="dpdp"}[5m]))', "rollbacks", "B")],
                     "ops", names=["commits", "rollbacks"]), 12, 8)
    b.add(timeseries("Rows read and written per second",
                     [target('sum(rate(pg_stat_database_tup_fetched{datname="dpdp"}[5m]))', "fetched", "A"),
                      target('sum(rate(pg_stat_database_tup_inserted{datname="dpdp"}[5m]) + '
                             'rate(pg_stat_database_tup_updated{datname="dpdp"}[5m]) + '
                             'rate(pg_stat_database_tup_deleted{datname="dpdp"}[5m]))', "written", "B")],
                     "rowsps", names=["fetched", "written"]), 12, 8)
    return b.json()


# ------------------------------------------------------------------ compliance operations
def operations() -> dict:
    b = Board("dpdp-compliance-ops", "DPDP · Compliance operations",
              "Day-to-day work for the privacy and security teams: consents, rights requests against their "
              "deadlines, open breaches and the CERT-In six-hour clock.")
    b.row("Deadlines now")
    b.add(stat("Rights requests overdue", f"sum(max by (tenant, regime) (dpdp_rights_requests_overdue{{{TENANT}}}))",
               thresholds=COUNT_BAD, text_mode="value"), 6, 4)
    b.add(stat("Due in the next 7 days", f"sum(max by (tenant, regime) (dpdp_rights_requests_due_7d{{{TENANT}}}))",
               thresholds=[(None, "text")], text_mode="value"), 6, 4)
    b.add(stat("Breach notifications overdue",
               f"sum(max by (tenant, regime, recipient) (dpdp_breach_duties_overdue{{{TENANT}}}))",
               thresholds=COUNT_BAD, text_mode="value"), 6, 4)
    b.add(stat("CERT-In report due in", f"min(max by (tenant, recipient) "
               f"(dpdp_breach_duty_next_due_seconds{{{TENANT},regime=\"cert_in\"}}))", "s",
               [(None, BAD), (0, WARN), (7200, "text")],
               "Time left on the earliest open six-hour CERT-In report. Negative means late. Empty when none is open.",
               text_mode="value"), 6, 4)
    b.row("Rights requests")
    b.add(timeseries("Open rights requests by law",
                     [target(f"sum by (regime) (max by (tenant, regime) (dpdp_rights_requests_open{{{TENANT}}}))",
                             "{{regime}}")], names=["dpdp", "gdpr", "uk_gdpr", "ccpa"]), 12, 8)
    b.add(timeseries("Overdue rights requests by law",
                     [target(f"sum by (regime) (max by (tenant, regime) (dpdp_rights_requests_overdue{{{TENANT}}}))",
                             "{{regime}}")], names=["dpdp", "gdpr", "uk_gdpr", "ccpa"],
                     description="Requests past the law's deadline. Paused requests (awaiting the requester) are excluded."),
          12, 8)
    b.row("Consent")
    b.add(timeseries("Consent ledger entries per hour",
                     [target(f"sum by (status) (increase((max by (tenant, status) "
                             f"(dpdp_consent_events_total{{{TENANT}}}))[1h:1m]))", "{{status}}")],
                     names=["granted", "withdrawn", "denied", "expired"],
                     description="New grants, withdrawals, denials and expiries recorded in the consent ledger."), 24, 8)
    b.row("Breaches and incidents")
    b.add(stat("Open incidents", f"sum(max by (tenant) (dpdp_breach_incidents_open{{{TENANT}}}))",
               thresholds=[(None, "text")], text_mode="value"), 6, 8)
    b.add(table("Open notification duties",
                [target(f"sum by (regime, recipient) (max by (tenant, regime, recipient) "
                        f"(dpdp_breach_duties_open{{{TENANT}}}))", instant=True, ref="A"),
                 target(f"sum by (regime, recipient) (max by (tenant, regime, recipient) "
                        f"(dpdp_breach_duties_overdue{{{TENANT}}}))", instant=True, ref="B"),
                 target(f"min by (regime, recipient) (max by (tenant, regime, recipient) "
                        f"(dpdp_breach_duty_next_due_seconds{{{TENANT}}}))", instant=True, ref="C")],
                {"regime": "Law", "recipient": "Notify", "Value #A": "Open", "Value #B": "Overdue",
                 "Value #C": "Next due in"},
                "Duties from every enabled law: the Board, data principals, supervisory authorities, CERT-In, NCIIPC. "
                "Next due is empty for duties whose deadline starts later, such as after notice to the regulator.",
                units={"Next due in": "s"}),
          18, 8)
    b.add(timeseries("Open breach duties by law",
                     [target(f"sum by (regime) (max by (tenant, regime, recipient) (dpdp_breach_duties_open{{{TENANT}}}))",
                             "{{regime}}")], names=["dpdp", "gdpr", "uk_gdpr", "ccpa", "cert_in", "it_act_70"]), 24, 8)
    b.row("Integrity")
    b.add(stat("Audit chain", f"min(max by (tenant) (dpdp_audit_chain_valid{{{TENANT}}}))",
               thresholds=[(None, BAD), (1, GOOD)],
               description="Verifies the hash chain since the last signed checkpoint. 1 = intact.",
               text_mode="value"), 8, 4)
    b.add(stat("Last signed checkpoint", f"max(max by (tenant) (dpdp_audit_checkpoint_age_seconds{{{TENANT}}}))", "s",
               [(None, GOOD), (7200, WARN), (86400, BAD)], text_mode="value"), 8, 4)
    b.add(stat("Dead webhook deliveries", f"sum(max by (tenant) (dpdp_webhook_deliveries{{{TENANT},status=\"dead\"}}))",
               thresholds=COUNT_BAD, text_mode="value"), 8, 4)
    return b.json()


# ------------------------------------------------------------------ executive
def executive() -> dict:
    b = Board("dpdp-executive", "DPDP · Executive view",
              "The compliance score for each law and overdue work over time. The score is the share of checks "
              "passing on the console's compliance overview.")
    b.add(stat("Overall compliance score", f"min(max by (tenant) (dpdp_compliance_overall_score{{{TENANT}}}))",
               "percent", SCORE_STEPS, "Lowest across the selected tenants.", text_mode="value"), 6, 6)
    b.add(stat("Overdue rights requests", f"sum(max by (tenant, regime) (dpdp_rights_requests_overdue{{{TENANT}}}))",
               thresholds=COUNT_BAD, text_mode="value"), 6, 6)
    b.add(stat("Overdue breach notifications",
               f"sum(max by (tenant, regime, recipient) (dpdp_breach_duties_overdue{{{TENANT}}}))",
               thresholds=COUNT_BAD, text_mode="value"), 6, 6)
    b.add(stat("Failing checks", f"sum(max by (tenant, regime) (dpdp_compliance_checks_failing{{{TENANT}}}))",
               thresholds=[(None, GOOD), (1, WARN)], text_mode="value"), 6, 6)
    b.add(score_gauge("Score by law", f"min by (regime) (max by (tenant, regime) (dpdp_compliance_score{{{TENANT}}}))",
                      "{{regime}}"), 10, 9)
    b.add(timeseries("Score by law over time",
                     [target(f"min by (regime) (max by (tenant, regime) (dpdp_compliance_score{{{TENANT}}}))",
                             "{{regime}}")], "percent",
                     names=["dpdp", "gdpr", "uk_gdpr", "ccpa", "cert_in", "it_act_70"]), 14, 9)
    b.add(timeseries("Overdue items over time",
                     [target(f"sum(max by (tenant, regime) (dpdp_rights_requests_overdue{{{TENANT}}}))",
                             "rights requests", "A"),
                      target(f"sum(max by (tenant, regime, recipient) (dpdp_breach_duties_overdue{{{TENANT}}}))",
                             "breach notifications", "B")],
                     names=["rights requests", "breach notifications"]), 14, 8)
    b.add(table("Scores by tenant and law",
                [target(f"max by (tenant, regime) (dpdp_compliance_score{{{TENANT}}})", instant=True, ref="A"),
                 target(f"max by (tenant, regime) (dpdp_compliance_checks_failing{{{TENANT}}})", instant=True, ref="B")],
                {"tenant": "Tenant", "regime": "Law", "Value #A": "Score", "Value #B": "Failing checks"},
                units={"Score": "percent"}), 10, 8)
    return b.json()


BOARDS = {"platform-health.json": platform, "compliance-operations.json": operations, "executive.json": executive}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    stale = []
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in BOARDS.items():
        text = json.dumps(fn(), indent=2) + "\n"
        path = OUT / name
        if a.check:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            path.write_text(text)
    if stale:
        print("out of date, run python scripts/gen_monitoring.py:", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
