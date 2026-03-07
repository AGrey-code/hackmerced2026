from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secscan.engine import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secscan",
        description="Evidence-first security analyzer for codebases and websites",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser("scan", help="Run security scan")
    scan_cmd.add_argument("--path", default=".", help="Codebase path to scan")
    scan_cmd.add_argument("--url", default=None, help="Optional website URL to probe")
    scan_cmd.add_argument("--out", default="findings.json", help="JSON output path")
    scan_cmd.add_argument("--html", default="report.html", help="HTML output path")
    scan_cmd.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high"],
        default="none",
        help="Exit non-zero when findings at/above this severity exist",
    )
    return parser


def _severity_rank(level: str) -> int:
    return {"none": 99, "low": 1, "medium": 2, "high": 3}.get(level, 99)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        _validate_path(args.path)
        context, findings = scan(
            target_path=args.path,
            target_url=args.url,
            out_json=args.out,
            out_html=args.html,
        )

        summary = {
            "target_path": context.target_path,
            "target_url": context.target_url,
            "total_findings": len(findings),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
            "json": str(Path(args.out).resolve()),
            "html": str(Path(args.html).resolve()) if args.html else None,
        }
        print(json.dumps(summary, indent=2))

        if args.fail_on != "none":
            threshold = _severity_rank(args.fail_on)
            if any(_severity_rank(f.severity) >= threshold for f in findings):
                return 2

    return 0


def _validate_path(path: str) -> None:
    if not Path(path).exists():
        raise SystemExit(f"Target path does not exist: {path}")


if __name__ == "__main__":
    sys.exit(main())
