#!/usr/bin/env python3
"""Generate the reference parts of the documentation from the code, so they cannot drift:

* docs/laws/<code>.md from the rule packs in dpdp/regimes/
* docs/api/endpoints.md and docs/api/openapi.json from the FastAPI app

    python scripts/gen_docs.py          # write
    python scripts/gen_docs.py --check  # exit 1 if the committed files are out of date (CI)
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dpdp import regimes  # noqa: E402

DOCS = ROOT / "docs"


def _dur(d: dict | None) -> str:
    if not d:
        return "—"
    if "setting" in d:
        return "`DPDP_DSAR_SLA_DAYS` (default 30)" + (f", never more than {d['cap_days']} days" if "cap_days" in d else "")
    for k, unit in (("months", "month"), ("business_days", "business day"), ("days", "day"), ("hours", "hour")):
        if k in d:
            n = d[k]
            s = f"{n} {unit}{'s' if n != 1 else ''}"
            return s + (f" after {d['from'].replace('_', ' ')}" if d.get("from", "aware_at") != "aware_at" else "")
    return d.get("rule", "").replace("_", " ")


def law_page(p: dict) -> str:
    out = [f"# {p['name']}", "", f"Pack code: `{p['code']}` · Jurisdiction: {p.get('jurisdiction', '—')} · "
           f"Regulator: {p['regulator']} · Last checked against sources: **{p['reviewed']}**", "",
           "!!! note \"Generated\"", "    This page is generated from "
           f"`dpdp/regimes/{p['code']}.json` by `scripts/gen_docs.py`. Edit the pack, not this page.", ""]
    if p.get("kind", "privacy") == "privacy":
        out += ["## Legal bases", "", ", ".join(f"`{b}`" for b in p["lawful_bases"]), ""]
        if p.get("child_age_note"):
            out += [f"Children: {p['child_age_note']}", ""]
        out += ["## Rights and deadlines", "", "| Request type | Right | Reference | Deadline | Extension | Acknowledge within |",
                "| --- | --- | --- | --- | --- | --- |"]
        for t, r in p["rights"].items():
            out.append(f"| `{t}` | {r['label']} | {r.get('ref', '')} | {_dur(r['deadline'])} | "
                       f"{('+' + _dur(r['extension'])) if 'extension' in r else '—'} | {_dur(r.get('ack'))} |")
        extras = []
        if p.get("roll_to_working_day"):
            extras.append("Deadlines that fall on a weekend or a listed holiday move to the next working day.")
        if p.get("pause_for_clarification"):
            extras.append("The clock can be paused while you wait for information you reasonably need "
                          "(`POST /v1/rights/requests/{id}/await-requester`, then `/resume`).")
        if p.get("honours_gpc"):
            extras.append("The Global Privacy Control signal is honoured as an opt-out of sale and sharing.")
        out += ["", *[f"- {e}" for e in extras], ""] if extras else [""]
    else:
        if p.get("applies_note"):
            out += [p["applies_note"], ""]
        if p.get("contacts"):
            out += ["## People the rules require", "", "| Role code | Role | Reference |", "| --- | --- | --- |"]
            out += [f"| `{c['role']}` | {c['label']} | {c['ref']} |" for c in p["contacts"]]
            out.append("")
        if p.get("controls"):
            out += ["## Controls", "", "| Control | Reference | Evidence activity | How often |", "| --- | --- | --- | --- |"]
            for c in p["controls"]:
                often = (f"every {c['every_months']} months" + (" (suggested)" if c.get("periodicity") == "recommended" else "")
                         if c.get("every_months") else "on every change")
                per = " per protected system" if c.get("per_system") else ""
                out.append(f"| {c['label']} | {c['ref']} | `{c['activity']}` | {often}{per} |")
            out.append("")
        if p.get("incident_categories"):
            out += ["## Incident types (Annexure I)", ""] + [f"{i}. {c}" for i, c in enumerate(p["incident_categories"], 1)] + [""]
        if p.get("log_retention_days"):
            out += [f"Log retention floor: **{p['log_retention_days']} days**.", ""]
        if p.get("notes"):
            out += [p["notes"], ""]
    out += ["## Breach and incident duties", "", "| Recipient | Duty | Reference | Due | When |", "| --- | --- | --- | --- | --- |"]
    for b in p["breach"]:
        out.append(f"| `{b['recipient']}` | {b['label']} | {b.get('ref', '')} | {_dur(b['due'])} | "
                   f"{(b.get('condition') or 'always').replace('_', ' ')} |")
    if p.get("notice_elements"):
        out += ["", "## Notice checklist", ""] + [f"- {n['text']} ({n['ref']})" for n in p["notice_elements"]]
    out += ["", "## Sources", ""] + [f"- <{s}>" if s.startswith("http") else f"- {s}" for s in p["sources"]]
    return "\n".join(out) + "\n"


def api_page(spec: dict) -> str:
    groups: dict[str, list] = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            groups.setdefault((op.get("tags") or ["other"])[0], []).append((path, method.upper(), op))
    out = ["# Endpoint reference", "", "!!! note \"Generated\"",
           "    Generated from the running application's OpenAPI schema by `scripts/gen_docs.py`. "
           "The full schema is in [openapi.json](openapi.json); a running server also serves it at `/docs`.", ""]
    for tag in sorted(groups):
        out += [f"## {tag}", "", "| Method | Path | Summary |", "| --- | --- | --- |"]
        for path, method, op in sorted(groups[tag], key=lambda x: (x[0], x[1])):
            summary = (op.get("description") or op.get("summary") or "").strip().splitlines()[0] if (
                op.get("description") or op.get("summary")) else ""
            out.append(f"| `{method}` | `{path}` | {summary.replace('|', '/')} |")
        out.append("")
    return "\n".join(out)


def generate() -> dict[pathlib.Path, str]:
    from dpdp.main import app
    spec = app.openapi()
    files = {DOCS / "laws" / f"{c}.md": law_page(p) for c, p in sorted(regimes.packs().items())}
    files[DOCS / "api" / "endpoints.md"] = api_page(spec)
    files[DOCS / "api" / "openapi.json"] = json.dumps(spec, indent=1, sort_keys=True, default=str) + "\n"
    return files


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    for path, text in generate().items():
        if check and path.suffix == ".json":
            continue  # the raw schema's formatting depends on library versions; it is regenerated at publish time
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    if stale:
        print("out of date, run python scripts/gen_docs.py:", *stale, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
