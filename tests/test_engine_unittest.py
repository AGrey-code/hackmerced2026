from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from secscan.engine import scan


class TestEngine(unittest.TestCase):
    def test_scan_detects_demo_vulnerabilities(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            out_json = base / "findings.json"
            out_html = base / "report.html"

            _, findings = scan(
                target_path="examples",
                target_url=None,
                out_json=str(out_json),
                out_html=str(out_html),
            )

            categories = {f.category for f in findings}
            self.assertTrue({"sqli", "cmdi", "ssrf", "xss", "idor"}.issubset(categories))

            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertGreaterEqual(report["summary"]["total"], 5)
            self.assertTrue(out_html.exists())


if __name__ == "__main__":
    unittest.main()
