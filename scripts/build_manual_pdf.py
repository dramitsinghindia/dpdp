#!/usr/bin/env python3
"""Build the whole documentation site as one PDF user manual, for reading offline or without the docs website.

    python scripts/build_manual_pdf.py --out dist/dpdp-user-manual.pdf

Pages follow the order of the `nav` in mkdocs.yml. Needs pandoc, Node.js and the web/ project's dependencies (npm ci in web/), whose Playwright prints the PDF.
"""
from __future__ import annotations

import argparse
import re
import subprocess  # nosec B404 - runs pandoc with fixed arguments
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SKIP = {"api/endpoints.md"}  # the full endpoint list is generated from OpenAPI; the PDF points to it instead

CSS = """
body { font-family: "Noto Sans", "DejaVu Sans", Arial, sans-serif; font-size: 10.5pt; line-height: 1.45; color: #1d2430; }
h1 { font-size: 20pt; border-bottom: 2px solid #3949ab; padding-bottom: 4px; page-break-before: always; color: #283593; }
h1.title { page-break-before: avoid; font-size: 28pt; border: none; margin-top: 35%; }
h2 { font-size: 14pt; color: #283593; } h3 { font-size: 12pt; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 9pt; page-break-inside: auto; }
th, td { border: 1px solid #c9d0dc; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #eef1f8; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; background: #f3f4f7; padding: 0 2px; }
pre { background: #f3f4f7; padding: 8px; white-space: pre-wrap; word-break: break-all; font-size: 8.5pt; }
pre code { background: none; }
img { max-width: 100%; }
header#title-block-header { page-break-after: always; }
nav#TOC { page-break-after: always; } nav#TOC ul { list-style: none; padding-left: 14px; } nav#TOC > ul > li { margin-top: 6px; font-weight: 600; }
nav#TOC > ul > li > ul { font-weight: normal; }
.admonition, details { border-left: 4px solid #3949ab; background: #f5f6fb; padding: 4px 10px; margin: 8px 0; }
"""


def nav_pages() -> list[str]:
    nav = (ROOT / "mkdocs.yml").read_text().split("\nnav:", 1)[1]
    return [m for m in re.findall(r":\s*([\w./-]+\.md)\s*$", nav, re.M) if m not in SKIP]


def clean(md: str, page: str) -> str:
    md = re.sub(r'<div class="grid cards" markdown>|</div>', "", md)
    md = re.sub(r"^(!!!|\?\?\?\+?) *(\w+)(?: \"([^\"]*)\")?\s*$", lambda m: f"**{m.group(3) or m.group(2).title()}:**", md, flags=re.M)
    md = re.sub(r"^ {4}(?=\S)", "", md, flags=re.M) if "!!!" in md or "???" in md else md
    md = re.sub(r"\]\((?!https?:|#)([^)]+)\)", lambda m: "]" + f"(#{Path(m.group(1)).stem})" if m.group(1).endswith(".md") or ".md#" in m.group(1) else m.group(0), md)
    md = re.sub(r"!\[([^\]]*)\]\((?:\.\./)?assets/", lambda m: f"![{m.group(1)}](" + str(DOCS / "assets") + "/", md)
    return md + "\n\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist/dpdp-user-manual.pdf")
    a = ap.parse_args()
    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
    parts = [clean((DOCS / p).read_text(), p) for p in nav_pages()]
    with tempfile.TemporaryDirectory() as d:
        md, html, css = Path(d) / "manual.md", Path(d) / "manual.html", Path(d) / "manual.css"
        md.write_text("".join(parts))
        css.write_text(CSS)
        subprocess.run(["pandoc", str(md), "-f", "markdown+pipe_tables+backtick_code_blocks-yaml_metadata_block", "-s", "--toc",  # noqa: S603, S607  # nosec B603 B607
                        "--toc-depth=2", "--embed-resources", "--css", str(css), "--resource-path", str(DOCS),
                        "--metadata", f"title=DPDP Compliance Platform: user manual (version {version})",
                        "--metadata", f"date={date.today():%d %B %Y}", "-o", str(html)], check=True)
        out = Path(a.out).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        footer = ('<div style="font-size:8px;width:100%;text-align:center;color:#666">'
                  f'DPDP Compliance Platform {version} · page <span class="pageNumber"></span> of <span class="totalPages"></span></div>')
        js = (Path(d) / "print.cjs")
        js.write_text("""const { chromium } = require("playwright");
(async () => { const [html, out, footer] = process.argv.slice(2);
  const b = await chromium.launch(); const p = await b.newPage();
  await p.goto("file://" + html);
  await p.pdf({ path: out, format: "A4", printBackground: true, displayHeaderFooter: true, headerTemplate: "<span></span>",
                footerTemplate: footer, margin: { top: "16mm", bottom: "18mm", left: "16mm", right: "16mm" } });
  await b.close(); })();""")
        # Playwright comes from the web/ project's dev dependencies (npm ci in web/)
        subprocess.run(["node", str(js), str(html), str(out), footer], check=True, cwd=ROOT / "web",  # noqa: S603, S607  # nosec B603 B607
                       env={**__import__("os").environ, "NODE_PATH": str(ROOT / "web" / "node_modules")})
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
