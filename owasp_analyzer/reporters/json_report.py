from __future__ import annotations

import json
from pathlib import Path

from owasp_analyzer.core.models import ScanReport


def write_json(report: ScanReport, out_path: Path) -> None:
    out_path.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
