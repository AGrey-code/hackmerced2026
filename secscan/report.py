from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from secscan.models import Finding, ScanContext


def write_json_report(context: ScanContext, findings: list[Finding], out_path: str) -> None:
    payload = {
        "scan_context": context.to_dict(),
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    Path(out_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_html_report(context: ScanContext, findings: list[Finding], out_path: str) -> None:
    stats = _summary(findings)
    rows = "\n".join(_render_row(f) for f in findings)

    html_doc = f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />
  <title>SecScan Report</title>
  <style>
    :root {{
      --bg: #f5f6f8;
      --fg: #101828;
      --card: #ffffff;
      --border: #d0d5dd;
      --accent: #0f766e;
      --high: #b42318;
      --med: #b54708;
      --low: #027a48;
    }}
    body {{ font-family: "IBM Plex Sans", "Segoe UI", sans-serif; background: radial-gradient(circle at top, #e7f8f6, #f5f6f8 45%); color: var(--fg); margin: 0; padding: 24px; }}
    .wrap {{ max-width: 1200px; margin: auto; }}
    .hdr {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 16px; }}
    .hdr h1 {{ margin: 0; font-size: 24px; }}
    .meta {{ color: #344054; font-size: 14px; margin-top: 8px; }}
    .stats {{ display: flex; gap: 12px; margin-top: 12px; flex-wrap: wrap; }}
    .badge {{ background: #ecfdf3; border: 1px solid #a6f4c5; border-radius: 999px; padding: 4px 10px; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
    th, td {{ border-bottom: 1px solid #eaecf0; text-align: left; padding: 10px 12px; vertical-align: top; font-size: 14px; }}
    th {{ background: #f2f4f7; font-size: 13px; letter-spacing: .02em; }}
    .sev-high {{ color: var(--high); font-weight: 700; }}
    .sev-medium {{ color: var(--med); font-weight: 700; }}
    .sev-low {{ color: var(--low); font-weight: 700; }}
    .mono {{ font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .evidence {{ margin: 0; padding-left: 16px; }}
    @media (max-width: 900px) {{
      body {{ padding: 10px; }}
      th, td {{ padding: 8px; font-size: 13px; }}
    }}
  </style>
</head>
<body>
<div class=\"wrap\">
  <section class=\"hdr\">
    <h1>SecScan Evidence Report</h1>
    <div class=\"meta\">Path: <span class=\"mono\">{context.target_path}</span> | URL: <span class=\"mono\">{context.target_url or 'n/a'}</span> | Started: <span class=\"mono\">{context.started_at}</span></div>
    <div class=\"stats\">
      <span class=\"badge\">Total: {stats['total']}</span>
      <span class=\"badge\">High: {stats['high']}</span>
      <span class=\"badge\">Medium: {stats['medium']}</span>
      <span class=\"badge\">Low: {stats['low']}</span>
    </div>
  </section>

  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Severity</th>
        <th>Category</th>
        <th>Where</th>
        <th>Evidence</th>
        <th>POC</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>
</body>
</html>
"""
    Path(out_path).write_text(html_doc, encoding="utf-8")


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {
        "total": len(findings),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }


def _render_row(finding: Finding) -> str:
    where = ""
    if finding.route:
        where = finding.route
    elif finding.location:
        where = f"{finding.location.file}:{finding.location.line}"
    elif finding.url:
        where = finding.url

    sev_class = f"sev-{finding.severity}"
    evidence_items = "".join(f"<li>{_escape(item)}</li>" for item in finding.evidence)

    poc = ""
    if finding.poc:
        steps = "<br/>".join(_escape(step) for step in finding.poc.steps)
        poc = f"<strong>Expected:</strong> {_escape(finding.poc.expected)}<br/><strong>Actual:</strong> {_escape(finding.poc.actual)}<br/><strong>Steps:</strong><br/>{steps}"

    return (
        "<tr>"
        f"<td class='mono'>{_escape(finding.id)}</td>"
        f"<td class='{sev_class}'>{_escape(finding.severity.upper())}</td>"
        f"<td>{_escape(finding.category)}</td>"
        f"<td class='mono'>{_escape(where)}</td>"
        f"<td><ul class='evidence'>{evidence_items}</ul></td>"
        f"<td>{poc}</td>"
        "</tr>"
    )


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
