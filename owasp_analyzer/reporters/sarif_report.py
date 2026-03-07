from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from owasp_analyzer.core.models import Finding, ScanReport


_SEV_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _rule_id(f: Finding) -> str:
    # Group SARIF rules by (scanner + title) so UI is usable.
    return f"{f.scanner_id}:{f.title}"


def write_sarif(report: ScanReport, out_path: Path) -> None:
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.findings:
        rid = _rule_id(f)
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "tags": list(sorted(set(f.tags + [f.owasp_id, f.owasp_name]))),
                    "owasp": f.owasp_id,
                    "confidence": f.confidence,
                    "severity": f.severity,
                },
            }

        locs: List[Dict[str, Any]] = []
        if f.location.path:
            loc: Dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location.path},
                }
            }
            if f.location.line:
                loc["physicalLocation"]["region"] = {"startLine": int(f.location.line)}
            locs.append(loc)
        elif f.location.url:
            locs.append({"logicalLocations": [{"fullyQualifiedName": f.location.url}]})

        results.append(
            {
                "ruleId": rid,
                "level": _SEV_TO_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.owasp_id} {f.title}: {f.evidence.message}"},
                "locations": locs,
                "properties": {
                    "finding_id": f.finding_id,
                    "scanner_id": f.scanner_id,
                    "owasp_id": f.owasp_id,
                    "owasp_name": f.owasp_name,
                    "confidence": f.confidence,
                    "severity": f.severity,
                },
            }
        )

    sarif: Dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.meta.tool_name,
                        "version": report.meta.tool_version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    out_path.write_text(json.dumps(sarif, indent=2, sort_keys=True), encoding="utf-8")
