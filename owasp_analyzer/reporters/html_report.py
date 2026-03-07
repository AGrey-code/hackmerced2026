from __future__ import annotations

import html
from pathlib import Path
from typing import Dict, List

from owasp_analyzer.core.models import Finding, ScanReport


def _group_by_owasp(findings: List[Finding]) -> Dict[str, List[Finding]]:
    out: Dict[str, List[Finding]] = {}
    for f in findings:
        out.setdefault(f.owasp_id, []).append(f)
    for k in out:
        out[k].sort(key=lambda x: (x.severity, x.title))
    return dict(sorted(out.items(), key=lambda kv: kv[0]))


def write_html(report: ScanReport, out_path: Path) -> None:
    grouped = _group_by_owasp(report.findings)
    total = len(report.findings)
    rows = []

    for owasp_id, items in grouped.items():
        rows.append(f"<h2>{html.escape(owasp_id)} - {html.escape(items[0].owasp_name)}</h2>")
        rows.append("<div class='grid'>")
        for f in items:
            loc = f.location.path or f.location.url or "(no location)"
            line = f"#{f.location.line}" if f.location.line else ""
            snippet = html.escape(f.evidence.snippet or "")
            refs = " ".join(
                f"<a href='{html.escape(r)}' target='_blank' rel='noreferrer'>ref</a>" for r in f.references
            )
            rows.append(
                """
                <div class='card'>
                  <div class='card-head'>
                    <div class='title'>{title}</div>
                    <div class='meta'>
                      <span class='pill sev sev-{sev}'>{sev}</span>
                      <span class='pill conf'>{conf}</span>
                      <span class='pill scan'>{scan}</span>
                    </div>
                  </div>
                  <div class='loc'>{loc}{line}</div>
                  <div class='desc'>{desc}</div>
                  <pre class='snippet'>{snippet}</pre>
                  <div class='fix'><b>Fix:</b> {fix}</div>
                  <div class='refs'>{refs}</div>
                </div>
                """.format(
                    title=html.escape(f.title),
                    sev=html.escape(f.severity),
                    conf=html.escape(f.confidence),
                    scan=html.escape(f.scanner_id),
                    loc=html.escape(loc),
                    line=html.escape(line),
                    desc=html.escape(f.description),
                    snippet=snippet,
                    fix=html.escape(f.remediation),
                    refs=refs,
                )
            )
        rows.append("</div>")

    body_html = "\n".join(rows) if rows else "<p>No findings.</p>"
    doc = f"""<!doctype html>
<html lang='en'>
<head>
  <meta charset='utf-8'/>
  <meta name='viewport' content='width=device-width, initial-scale=1'/>
  <title>OWASP Analyzer Report</title>
  <style>
    :root {{
      --bg: #0b1220;
      --panel: rgba(255,255,255,0.06);
      --panel2: rgba(255,255,255,0.09);
      --text: #eaf0ff;
      --muted: rgba(234,240,255,0.72);
      --border: rgba(234,240,255,0.16);
      --accent: #9fe870;
      --warn: #ffcc66;
      --err: #ff6b6b;
      --info: #69b7ff;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial;
    }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(1200px 800px at 20% 0%, rgba(159,232,112,0.12), transparent 55%),
                  radial-gradient(900px 600px at 90% 10%, rgba(105,183,255,0.10), transparent 60%),
                  radial-gradient(900px 700px at 50% 100%, rgba(255,204,102,0.08), transparent 60%),
                  var(--bg);
      color: var(--text);
    }}
    header {{
      padding: 28px 20px 12px 20px;
      border-bottom: 1px solid var(--border);
      background: linear-gradient(180deg, rgba(255,255,255,0.06), transparent);
    }}
    h1 {{
      margin: 0;
      letter-spacing: 0.2px;
      font-weight: 700;
      font-size: 22px;
    }}
    .sub {{
      margin-top: 8px;
      color: var(--muted);
      font-family: var(--mono);
      font-size: 12px;
      line-height: 1.4;
      white-space: pre-wrap;
    }}
    main {{ padding: 16px 20px 40px 20px; }}
    h2 {{ margin: 18px 0 10px 0; font-size: 16px; color: #ffffff; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; }}
    .card {{
      border: 1px solid var(--border);
      background: var(--panel);
      border-radius: 14px;
      padding: 12px 12px;
      box-shadow: 0 10px 20px rgba(0,0,0,0.22);
    }}
    .card-head {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }}
    .title {{ font-weight: 650; font-size: 14px; }}
    .meta {{ display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }}
    .pill {{
      font-family: var(--mono);
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--panel2);
      color: var(--text);
    }}
    .sev-high, .sev-critical {{ border-color: rgba(255,107,107,0.4); background: rgba(255,107,107,0.10); }}
    .sev-medium {{ border-color: rgba(255,204,102,0.4); background: rgba(255,204,102,0.10); }}
    .sev-low {{ border-color: rgba(159,232,112,0.35); background: rgba(159,232,112,0.08); }}
    .sev-info {{ border-color: rgba(105,183,255,0.35); background: rgba(105,183,255,0.08); }}
    .loc {{
      margin-top: 8px;
      color: var(--muted);
      font-family: var(--mono);
      font-size: 11px;
      overflow-wrap: anywhere;
    }}
    .desc {{ margin-top: 10px; color: var(--muted); font-size: 13px; line-height: 1.35; }}
    .snippet {{
      margin-top: 10px;
      background: rgba(0,0,0,0.35);
      border: 1px solid rgba(255,255,255,0.08);
      border-radius: 10px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 11px;
      white-space: pre-wrap;
      overflow-x: auto;
    }}
    .fix {{ margin-top: 10px; font-size: 13px; line-height: 1.35; }}
    .refs {{ margin-top: 10px; font-size: 12px; color: var(--muted); }}
    a {{ color: #b4d8ff; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>
  <header>
    <h1>Proof-Driven OWASP Analyzer Report</h1>
    <div class='sub'>project={html.escape(report.meta.project_name)}\npath={html.escape(report.meta.target_path or "-")}\nurl={html.escape(report.meta.target_url or "-")}\nstarted={html.escape(report.meta.started_at)}\nfinished={html.escape(report.meta.finished_at)}\nfindings={total}</div>
  </header>
  <main>
    {body_html}
  </main>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")
