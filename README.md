# Proof-Driven OWASP Analyzer (MVP)

Defensive-only CLI that scans a local codebase (and optionally a URL with explicit opt-in) and maps findings to **OWASP Top 10 (2021)**.

This MVP is designed to be **proof/evidence-driven**: findings include file/line evidence or HTTP header evidence, plus practical fix guidance.

## Quickstart

Requirements: Python 3.10+ (stdlib only).

Show help:

```bash
python -m owasp_analyzer.cli --help
```

Run a sample scan against the included examples:

```bash
python -m owasp_analyzer.cli scan --path examples --out-dir out --formats json sarif html
```

Open the HTML report:

- `out/report.html`

## Web UI (Vue)

Run the local web interface from `./web`:

```bash
python web/server.py
```

Then open:

- `http://127.0.0.1:8000`

The UI calls API endpoints exposed by the same server:

- `GET /api/scanners`
- `POST /api/scan`

Generated report files are written under:

- `out/web/<timestamp>/`

## Outputs

- Normalized JSON: `out/report.json`
- SARIF 2.1.0: `out/report.sarif.json`
- HTML: `out/report.html`

## Scanners (Plugin-Style)

List scanners:

```bash
python -m owasp_analyzer.cli list-scanners
```

Enable/disable scanners:

```bash
python -m owasp_analyzer.cli scan --path . --disable-scanners web_passive
python -m owasp_analyzer.cli scan --path . --enable-scanners static_code dependencies
```

## Optional URL Checks (Safe-Only)

Passive web checks are **disabled by default** and require explicit opt-in.

By default, URL fetching is limited to **localhost/loopback** to avoid fetching external web content.

```bash
python -m owasp_analyzer.cli scan --path . --url https://localhost:8443 --allow-network
```

To fetch a non-local URL (only for environments you control):

```bash
python -m owasp_analyzer.cli scan --path . --url https://staging.example --allow-network --allow-external-url
```

## Limitations (MVP)

- Heuristic detections (no full dataflow/taint analysis).
- Dependency checks focus on hygiene (pinning/sources), not CVE lookups.
- Web checks are passive headers/cookies only; no crawling, fuzzing, or payload injection.

## Hackathon Demo Ideas

1) Demo “proof-driven” findings with line-level evidence + fix guidance mapped to OWASP A01..A10.
2) Export SARIF and upload as a CI artifact / GitHub Code Scanning input.
3) Add a custom scanner plugin under `owasp_analyzer/scanners/` and toggle via CLI flags.
