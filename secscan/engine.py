from __future__ import annotations

from collections import defaultdict

from secscan.models import Finding, ScanContext
from secscan.report import write_html_report, write_json_report
from secscan.route_inventory import discover_routes
from secscan.static_checks import run_static_checks
from secscan.web_checks import run_web_checks


def scan(
    target_path: str,
    target_url: str | None,
    out_json: str,
    out_html: str | None = None,
) -> tuple[ScanContext, list[Finding]]:
    context = ScanContext(target_path=target_path, target_url=target_url)

    routes = discover_routes(target_path)
    findings = run_static_checks(target_path, routes)

    if target_url:
        findings.extend(run_web_checks(target_url))

    findings.extend(_route_inventory_findings(routes))
    findings = _dedupe(findings)

    write_json_report(context, findings, out_json)
    if out_html:
        write_html_report(context, findings, out_html)

    return context, findings


def _route_inventory_findings(routes: list) -> list[Finding]:
    # Inventory items are represented as low-risk informational findings.
    by_method = defaultdict(int)
    for route in routes:
        by_method[route.method] += 1

    if not routes:
        return []

    evidence = [f"Discovered {len(routes)} route definitions"]
    evidence.extend(f"{k}: {v}" for k, v in sorted(by_method.items()))

    return [
        Finding(
            id="ROUTES-INVENTORY",
            title="Route inventory generated",
            category="inventory",
            severity="low",
            evidence=evidence,
            confidence=1.0,
            scanner="inventory",
        )
    ]


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    deduped: list[Finding] = []

    severity_order = {"high": 3, "medium": 2, "low": 1}
    findings_sorted = sorted(findings, key=lambda f: severity_order.get(f.severity, 0), reverse=True)

    for finding in findings_sorted:
        key = (
            finding.category,
            finding.route or finding.url or (finding.location.file if finding.location else ""),
            finding.title,
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)

    return deduped
