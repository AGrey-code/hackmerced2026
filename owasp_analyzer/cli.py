from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from owasp_analyzer.config import load_config
from owasp_analyzer.core.registry import default_registry
from owasp_analyzer.core.runner import run_scan
from owasp_analyzer.reporters.html_report import write_html
from owasp_analyzer.reporters.json_report import write_json
from owasp_analyzer.reporters.sarif_report import write_sarif


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="owasp-analyzer",
        description="Proof-Driven OWASP Analyzer (defensive-only MVP).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list-scanners", help="List available scanners")
    p_list.add_argument("--json", action="store_true", help="Output as JSON")

    p_scan = sub.add_parser("scan", help="Scan a path and optional URL")
    p_scan.add_argument("--path", required=True, help="Local filesystem path to scan")
    p_scan.add_argument("--url", default=None, help="Optional URL for passive header checks (requires --allow-network)")
    p_scan.add_argument("--allow-network", action="store_true", help="Enable passive web checks that fetch --url")
    p_scan.add_argument(
        "--allow-external-url",
        action="store_true",
        help="Allow fetching non-local URLs (by default only localhost/loopback is allowed)",
    )
    p_scan.add_argument("--config", default=None, help="JSON config file")
    p_scan.add_argument("--out-dir", default="out", help="Output directory (default: out)")
    p_scan.add_argument(
        "--formats",
        nargs="+",
        choices=["json", "sarif", "html", "all"],
        default=["all"],
        help="Report formats to generate",
    )
    p_scan.add_argument(
        "--enable-scanners",
        nargs="*",
        default=None,
        help="Only run these scanner IDs (space-separated)",
    )
    p_scan.add_argument(
        "--disable-scanners",
        nargs="*",
        default=None,
        help="Disable these scanner IDs (space-separated)",
    )

    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    reg = default_registry()

    if args.cmd == "list-scanners":
        infos = reg.list_infos()
        if args.json:
            print(json.dumps([i.__dict__ for i in infos], indent=2, sort_keys=True))
        else:
            for i in infos:
                print(f"{i.scanner_id}: {i.name} - {i.description}")
        return 0

    if args.cmd == "scan":
        cfg = load_config(args.config)
        report = run_scan(
            registry=reg,
            config=cfg,
            target_path=args.path,
            target_url=args.url,
            enable_scanners=args.enable_scanners,
            disable_scanners=args.disable_scanners,
            allow_network=bool(args.allow_network),
            allow_external_url=bool(args.allow_external_url),
        )

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        formats = set(args.formats)
        if "all" in formats:
            formats = {"json", "sarif", "html"}

        if "json" in formats:
            write_json(report, out_dir / "report.json")
        if "sarif" in formats:
            write_sarif(report, out_dir / "report.sarif.json")
        if "html" in formats:
            write_html(report, out_dir / "report.html")

        # small human output
        print(f"Findings: {len(report.findings)}")
        print(f"Wrote: {out_dir / 'report.json'}")
        print(f"Wrote: {out_dir / 'report.sarif.json'}")
        print(f"Wrote: {out_dir / 'report.html'}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
