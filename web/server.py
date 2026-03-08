from __future__ import annotations

import base64
import json
import shlex
import sys
import tempfile
import traceback
from dataclasses import asdict
from datetime import datetime
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

WEB_DIR = Path(__file__).resolve().parent
REPO_ROOT = WEB_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from owasp_analyzer.config import AnalyzerConfig, WebConfig, load_config
from owasp_analyzer.cli import _parse_args
from owasp_analyzer.core.registry import default_registry
from owasp_analyzer.core.runner import run_scan
from owasp_analyzer.reporters.html_report import write_html
from owasp_analyzer.reporters.json_report import write_json
from owasp_analyzer.reporters.sarif_report import write_sarif

LATEST_RESULT_FILE = REPO_ROOT / "out" / "web" / "latest_scan.json"


def _json_response(handler: SimpleHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def _build_config(raw: dict[str, Any]) -> AnalyzerConfig:
    defaults = AnalyzerConfig()
    web_raw = raw.get("web", {}) if isinstance(raw.get("web"), dict) else {}

    return AnalyzerConfig(
        project_name=str(raw.get("project_name", defaults.project_name)),
        max_files=int(raw.get("max_files", defaults.max_files)),
        max_file_bytes=int(raw.get("max_file_bytes", defaults.max_file_bytes)),
        exclude_dir_names=list(raw.get("exclude_dir_names", defaults.exclude_dir_names)),
        exclude_file_globs=list(raw.get("exclude_file_globs", defaults.exclude_file_globs)),
        web=WebConfig(
            timeout_seconds=int(web_raw.get("timeout_seconds", defaults.web.timeout_seconds)),
            max_bytes=int(web_raw.get("max_bytes", defaults.web.max_bytes)),
        ),
    )


def _write_uploaded_files(uploaded_files: list[dict[str, Any]], root: Path) -> None:
    for item in uploaded_files:
        rel_path_raw = str(item.get("path", "")).strip()
        content_b64 = str(item.get("content_base64", "")).strip()
        if not rel_path_raw:
            continue

        rel_path = Path(rel_path_raw)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            raise ValueError(f"Unsafe uploaded path: {rel_path_raw}")

        try:
            decoded = base64.b64decode(content_b64, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Invalid base64 content for {rel_path_raw}") from exc

        out_path = root / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(decoded)


def _load_latest_result() -> dict[str, Any] | None:
    if not LATEST_RESULT_FILE.exists():
        return None
    return json.loads(LATEST_RESULT_FILE.read_text(encoding="utf-8"))


def _store_latest_result(payload: dict[str, Any]) -> None:
    LATEST_RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)
    LATEST_RESULT_FILE.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")


def _send_file_response(handler: SimpleHTTPRequestHandler, file_path: Path, content_type: str) -> None:
    raw = file_path.read_bytes()
    handler.send_response(HTTPStatus.OK)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def _build_cli_scan_args(
    payload: dict[str, Any],
    target_path: str,
    config_path: str | None,
) -> list[str]:
    cli_args: list[str] = ["scan", "--path", target_path]

    target_url = str(payload.get("target_url", "")).strip()
    if target_url:
        cli_args.extend(["--url", target_url])

    if bool(payload.get("allow_network", False)):
        cli_args.append("--allow-network")
    if bool(payload.get("allow_external_url", False)):
        cli_args.append("--allow-external-url")

    out_dir = str(payload.get("out_dir", "")).strip()
    if out_dir:
        cli_args.extend(["--out-dir", out_dir])

    formats = payload.get("formats", ["all"])
    if isinstance(formats, list) and formats:
        cli_args.extend(["--formats", *[str(fmt) for fmt in formats]])

    scanner_ids = payload.get("scanner_ids") or payload.get("enable_scanners") or []
    if scanner_ids:
        cli_args.extend(["--enable-scanners", *[str(s) for s in scanner_ids]])

    if config_path:
        cli_args.extend(["--config", config_path])

    extra_cli_args = str(payload.get("extra_cli_args", "")).strip()
    if extra_cli_args:
        extra = shlex.split(extra_cli_args)
        cli_args.extend(extra)

    return cli_args


def _run_cli_scan_args(cli_args: list[str]) -> tuple[dict[str, Any], dict[str, str]]:
    try:
        args = _parse_args(cli_args)
    except SystemExit as exc:
        raise ValueError(f"Invalid CLI args: {' '.join(cli_args)}") from exc

    if args.cmd != "scan":
        raise ValueError("Only 'scan' command is supported by /api/scan")

    cfg = load_config(args.config)
    reg = default_registry()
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

    files_written: dict[str, str] = {}
    if "json" in formats:
        p = out_dir / "report.json"
        write_json(report, p)
        files_written["json"] = str(p.resolve())
    if "sarif" in formats:
        p = out_dir / "report.sarif.json"
        write_sarif(report, p)
        files_written["sarif"] = str(p.resolve())
    if "html" in formats:
        p = out_dir / "report.html"
        write_html(report, p)
        files_written["html"] = str(p.resolve())

    return report.to_dict(), files_written


class AnalyzerHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            _json_response(self, HTTPStatus.OK, {"ok": True})
            return

        if parsed.path == "/api/scanners":
            reg = default_registry()
            scanners = [asdict(item) for item in reg.list_infos()]
            _json_response(self, HTTPStatus.OK, {"scanners": scanners})
            return
        if parsed.path in {"/api/scan", "/api/latest-scan"}:
            latest = _load_latest_result()
            if latest is None:
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": "No scan results yet"})
            else:
                _json_response(self, HTTPStatus.OK, latest)
            return
        if parsed.path == "/api/report-file":
            latest = _load_latest_result()
            if latest is None:
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": "No scan results yet"})
                return

            files_written = latest.get("files_written", {})
            query = parse_qs(parsed.query)
            report_format = str((query.get("format") or [""])[0]).strip().lower()
            if report_format not in {"json", "sarif", "html"}:
                _json_response(self, HTTPStatus.BAD_REQUEST, {"error": "format must be one of: json, sarif, html"})
                return

            file_name = files_written.get(report_format)
            if not file_name:
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": f"No {report_format} report in latest scan"})
                return

            file_path = Path(file_name)
            if not file_path.exists() or not file_path.is_file():
                _json_response(self, HTTPStatus.NOT_FOUND, {"error": f"Report file not found: {file_name}"})
                return

            content_types = {
                "json": "application/json; charset=utf-8",
                "sarif": "application/json; charset=utf-8",
                "html": "text/html; charset=utf-8",
            }
            _send_file_response(self, file_path, content_types[report_format])
            return

        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/scan":
            _json_response(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b"{}"
            payload = json.loads(body.decode("utf-8")) if body else {}

            uploaded_files = payload.get("uploaded_files") or []
            target_path = str(payload.get("target_path", ".")).strip() or "."
            config_payload = payload.get("config", {})
            out_dir = str(payload.get("out_dir", "")).strip()
            if not out_dir:
                stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
                out_dir = str((REPO_ROOT / "out" / "web" / stamp).resolve())

            with tempfile.TemporaryDirectory(prefix="owasp_web_upload_") as tmpdir:
                if uploaded_files:
                    _write_uploaded_files(uploaded_files, Path(tmpdir))
                    target_path = tmpdir

                config_path: str | None = None
                if isinstance(config_payload, dict) and config_payload:
                    cfg = _build_config(config_payload)
                    config_path_obj = Path(tmpdir) / "web_config.json"
                    config_path_obj.write_text(
                        json.dumps(
                            {
                                "project_name": cfg.project_name,
                                "max_files": cfg.max_files,
                                "max_file_bytes": cfg.max_file_bytes,
                                "exclude_dir_names": cfg.exclude_dir_names,
                                "exclude_file_globs": cfg.exclude_file_globs,
                                "web": {
                                    "timeout_seconds": cfg.web.timeout_seconds,
                                    "max_bytes": cfg.web.max_bytes,
                                },
                            },
                            ensure_ascii=True,
                        ),
                        encoding="utf-8",
                    )
                    config_path = str(config_path_obj)

                cli_payload = dict(payload)
                cli_payload["out_dir"] = out_dir
                cli_args = _build_cli_scan_args(cli_payload, target_path=target_path, config_path=config_path)
                report_dict, files_written = _run_cli_scan_args(cli_args)

            response_payload = {"report": report_dict, "files_written": files_written, "cli_args_used": cli_args}
            _store_latest_result(response_payload)
            _json_response(self, HTTPStatus.OK, response_payload)
        except Exception as exc:  # noqa: BLE001
            _json_response(
                self,
                HTTPStatus.BAD_REQUEST,
                {
                    "error": str(exc),
                    "traceback": traceback.format_exc(),
                },
            )


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), AnalyzerHandler)
    print("OWASP web UI server listening on http://127.0.0.1:8000")
    server.serve_forever()
