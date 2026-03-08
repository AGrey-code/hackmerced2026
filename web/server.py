from __future__ import annotations

import base64
import json
import sys
import tempfile
import traceback
from dataclasses import asdict
from datetime import datetime
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

WEB_DIR = Path(__file__).resolve().parent
REPO_ROOT = WEB_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from owasp_analyzer.config import AnalyzerConfig, WebConfig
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
            target_url = str(payload.get("target_url", "")).strip() or None
            allow_network = bool(payload.get("allow_network", False))
            allow_external_url = bool(payload.get("allow_external_url", False))
            enable_scanners = payload.get("enable_scanners")
            disable_scanners = payload.get("disable_scanners")
            formats = payload.get("formats", ["json"])

            config_payload = payload.get("config", {})
            config = _build_config(config_payload if isinstance(config_payload, dict) else {})

            reg = default_registry()
            with tempfile.TemporaryDirectory(prefix="owasp_web_upload_") as tmpdir:
                if uploaded_files:
                    _write_uploaded_files(uploaded_files, Path(tmpdir))
                    target_path = tmpdir

                report = run_scan(
                    registry=reg,
                    config=config,
                    target_path=target_path,
                    target_url=target_url,
                    enable_scanners=enable_scanners,
                    disable_scanners=disable_scanners,
                    allow_network=allow_network,
                    allow_external_url=allow_external_url,
                )

            normalized_formats = set(str(item).lower() for item in formats)
            if "all" in normalized_formats:
                normalized_formats = {"json", "sarif", "html"}

            files_written: dict[str, str] = {}
            if normalized_formats:
                stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
                out_dir = REPO_ROOT / "out" / "web" / stamp
                out_dir.mkdir(parents=True, exist_ok=True)

                if "json" in normalized_formats:
                    p = out_dir / "report.json"
                    write_json(report, p)
                    files_written["json"] = str(p)
                if "sarif" in normalized_formats:
                    p = out_dir / "report.sarif.json"
                    write_sarif(report, p)
                    files_written["sarif"] = str(p)
                if "html" in normalized_formats:
                    p = out_dir / "report.html"
                    write_html(report, p)
                    files_written["html"] = str(p)

            response_payload = {"report": report.to_dict(), "files_written": files_written}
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
