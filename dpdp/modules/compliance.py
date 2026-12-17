"""One page across every enabled law: a score per law built from named, checkable conditions, what is overdue now,
what falls due next, and how rights requests have been handled month by month.

The score is the share of checks that pass. Every check says what it looked at, so a low score always comes with
the reason; nothing is weighted by guesswork.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from psycopg import Cursor

from dpdp import regimes
from dpdp.config import REQUIRED_NOTICE_LOCALES
from dpdp.core import db
from dpdp.core.auth import Caller, require

router = APIRouter(tags=["governance"])


def _check(id_: str, label: str, ok: bool, detail: str = "", link: str | None = None) -> dict:
    return {"id": id_, "label": label, "ok": bool(ok), "detail": detail, "link": link}


def _requests(cur: Cursor, tid, regime: str) -> dict:
    return cur.execute("""SELECT count(*) FILTER (WHERE closed_at IS NULL) AS open,
                                 count(*) FILTER (WHERE closed_at IS NULL AND due_at < now() AND paused_at IS NULL) AS overdue,
                                 count(*) FILTER (WHERE closed_at > due_at) AS closed_late
                          FROM rights.requests WHERE tenant_id=%s AND regime=%s""", (tid, regime)).fetchone()


def _duties(cur: Cursor, tid, regime: str) -> dict:
    return cur.execute("""SELECT count(*) FILTER (WHERE o.status='open') AS open,
                                 count(*) FILTER (WHERE o.status='open' AND o.due_at < now()) AS overdue
                          FROM breach.obligations o JOIN breach.incidents i USING (incident_id)
                          WHERE o.tenant_id=%s AND o.regime=%s AND NOT i.is_drill""", (tid, regime)).fetchone()


def _privacy_checks(cur: Cursor, tid, code: str) -> list[dict]:
    req, duties = _requests(cur, tid, code), _duties(cur, tid, code)
    checks = [_check("requests_on_time", "No overdue rights requests", req["overdue"] == 0,
                     f"{req['overdue']} overdue of {req['open']} open", "/console/requests?overdue=true"),
              _check("breach_duties_on_time", "No overdue breach notifications", duties["overdue"] == 0,
                     f"{duties['overdue']} overdue of {duties['open']} open", "/console/breaches")]
    one = lambda q, *p: cur.execute(q, (tid, *p)).fetchone()  # noqa: E731
    if code == "dpdp":
        board = one("""SELECT count(*) AS n FROM breach.incidents WHERE tenant_id=%s AND NOT is_drill
                       AND status NOT IN ('report_filed','closed') AND report_due_effective_at < now()""")["n"]
        halts = one("""SELECT count(*) AS n FROM consent.halt_acknowledgments WHERE tenant_id=%s AND acked_at IS NULL
                       AND due_at < now()""")["n"]
        notice = one("""SELECT max(cnt) AS locales FROM (SELECT count(DISTINCT i.locale) AS cnt FROM consent.notice_versions v
                        JOIN consent.notice_items i USING (notice_version_id) WHERE v.tenant_id=%s AND v.status='published'
                        GROUP BY v.notice_version_id) x""")["locales"] or 0
        receipts = one("""SELECT count(*) AS n FROM lifecycle.erasure_tasks WHERE tenant_id=%s AND status='failed'""")["n"]
        dpo = one("SELECT dpo_contact FROM core.tenants WHERE tenant_id=%s")["dpo_contact"] or {}
        policies = one("SELECT count(*) AS n FROM lifecycle.retention_policies WHERE tenant_id=%s AND active")["n"]
        no_dpa = one("SELECT count(*) AS n FROM vendor.processors WHERE tenant_id=%s AND status='onboarding'")["n"]
        checks += [
            _check("board_report", "Detailed breach reports filed within 72 hours", board == 0, f"{board} overdue", "/console/breaches"),
            _check("withdrawals_acknowledged", "Every system acknowledged consent withdrawals in time", halts == 0,
                   f"{halts} overdue acknowledgements", "/console/consent"),
            _check("notice_published", "A notice is published in English and the 22 Eighth Schedule languages",
                   notice >= len(REQUIRED_NOTICE_LOCALES), f"{notice} of {len(REQUIRED_NOTICE_LOCALES)} languages", "/console/consent"),
            _check("dpo_published", "DPO or contact person published (Rule 9)", bool(dpo.get("email") or dpo.get("phone"))),
            _check("retention_policies", "Retention policies set (Rule 8)", policies > 0, f"{policies} active", "/console/erasure"),
            _check("erasure_receipts", "Every system and processor confirmed its erasures", receipts == 0,
                   f"{receipts} without a receipt in time", "/console/erasure"),
            _check("processor_contracts", "Every processor has a checked contract", no_dpa == 0, f"{no_dpa} without", "/console/vendors"),
        ]
    if regimes.get(code).get("honours_gpc"):
        late = one("""SELECT count(*) AS n FROM core.deliveries d JOIN core.outbox o USING (event_id)
                      WHERE d.tenant_id=%s AND o.topic='privacy.v1' AND d.status='dead'""")["n"]
        checks.append(_check("opt_outs_delivered", "Opt-outs reached every downstream system", late == 0,
                              f"{late} deliveries failed", "/console"))
    if any(b in regimes.get(code)["lawful_bases"] for b in ("legitimate_interests",)):
        missing = one("""SELECT count(*) AS n FROM consent.purposes WHERE tenant_id=%s AND active
                         AND lawful_basis='legitimate_interests' AND coalesce(basis_note,'')=''""")["n"]
        checks.append(_check("li_documented", "Legitimate interests are described for every such purpose", missing == 0,
                             f"{missing} without a description", "/console/consent"))
    return checks


def _security_checks(sec: dict, code: str) -> list[dict]:
    pack = next((p for p in sec["packs"] if p["regime"] == code), None)
    if not pack:
        return []
    checks = [_check(f"role_{r['role']}", f"{r['label']} appointed", bool(r["holder"]), r["ref"], "/console/security")
              for r in pack["contacts"]]
    for c in pack["controls"]:
        label = c["label"] + (f" ({c['system']})" if c["system"] else "")
        checks.append(_check(f"control_{c['id']}{'_' + c['system'] if c['system'] else ''}", label,
                             c["status"] in ("ok", "due_soon"), c["status"].replace("_", " "), "/console/security"))
    return checks


def overview_data(cur: Cursor, tid) -> dict:
    from dpdp.modules import security
    now = datetime.now(UTC)
    codes = regimes.for_tenant(cur, tid)
    sec = security.compliance_data(cur, tid) if any(not regimes.is_privacy(c) for c in codes) else {"packs": []}
    laws = []
    for code in codes:
        checks = _privacy_checks(cur, tid, code) if regimes.is_privacy(code) else _security_checks(sec, code)
        passed = sum(c["ok"] for c in checks)
        p = regimes.get(code)
        laws.append({"regime": code, "name": p["name"], "kind": p.get("kind", "privacy"), "reviewed": p["reviewed"],
                     "score": round(100 * passed / len(checks)) if checks else 100, "passed": passed, "total": len(checks),
                     "failing": [c for c in checks if not c["ok"]], "checks": checks})

    horizon = now + timedelta(days=14)
    upcoming = []
    for r in cur.execute("""SELECT reference_no, type, regime, due_at, request_id FROM rights.requests WHERE tenant_id=%s
                            AND closed_at IS NULL AND paused_at IS NULL AND due_at < %s ORDER BY due_at LIMIT 50""",
                         (tid, horizon)):
        upcoming.append({"kind": "rights_request", "regime": r["regime"], "due_at": r["due_at"],
                         "title": f"{r['reference_no']} ({r['type'].replace('_', ' ')})",
                         "link": f"/console/requests/{r['request_id']}"})
    for o in cur.execute("""SELECT o.regime, o.label, o.due_at, i.reference_no, i.incident_id FROM breach.obligations o
                            JOIN breach.incidents i USING (incident_id) WHERE o.tenant_id=%s AND o.status='open'
                            AND o.due_at IS NOT NULL AND o.due_at < %s AND NOT i.is_drill ORDER BY o.due_at LIMIT 50""",
                         (tid, horizon)):
        upcoming.append({"kind": "breach_duty", "regime": o["regime"], "due_at": o["due_at"],
                         "title": f"{o['reference_no']}: {o['label']}", "link": f"/console/breaches/{o['incident_id']}"})
    for p in sec["packs"]:
        for c in p["controls"]:
            if c["next_due"] and c["next_due"] < horizon:
                upcoming.append({"kind": "security_control", "regime": p["regime"], "due_at": c["next_due"],
                                 "title": c["label"] + (f" ({c['system']})" if c["system"] else ""), "link": "/console/security"})
    upcoming.sort(key=lambda x: x["due_at"])
    for u in upcoming:
        u["overdue"] = u["due_at"] < now

    trend = cur.execute("""SELECT to_char(date_trunc('month', closed_at), 'YYYY-MM') AS month, count(*) AS closed,
                                  count(*) FILTER (WHERE closed_at <= due_at) AS on_time
                           FROM rights.requests WHERE tenant_id=%s AND closed_at >= date_trunc('month', now()) - interval '5 months'
                           GROUP BY 1 ORDER BY 1""", (tid,)).fetchall()
    received = {r["month"]: r["n"] for r in cur.execute(
        """SELECT to_char(date_trunc('month', received_at), 'YYYY-MM') AS month, count(*) AS n FROM rights.requests
           WHERE tenant_id=%s AND received_at >= date_trunc('month', now()) - interval '5 months' GROUP BY 1""", (tid,))}
    first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    months = [regimes.add_months(first, -i).strftime("%Y-%m") for i in range(5, -1, -1)]
    by_month = {t["month"]: t for t in trend}
    trend_rows = [{"month": m, "received": received.get(m, 0), "closed": by_month.get(m, {}).get("closed", 0),
                   "on_time": by_month.get(m, {}).get("on_time", 0)} for m in months]

    total_checks = sum(l_["total"] for l_ in laws)
    return {"generated_at": now, "overall": round(100 * sum(l_["passed"] for l_ in laws) / total_checks) if total_checks else 100,
            "laws": laws, "overdue": [u for u in upcoming if u["overdue"]], "upcoming": [u for u in upcoming if not u["overdue"]],
            "requests_trend": trend_rows}


@router.get("/v1/compliance/overview")
def overview(caller: Caller = Depends(require("governance:admin", "audit:read", "security:admin", "admin"))):
    with db.tx(caller.tenant_id, caller.actor) as cur:
        return overview_data(cur, caller.tenant_id)
