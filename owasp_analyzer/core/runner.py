from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from owasp_analyzer import __version__
from owasp_analyzer.config import AnalyzerConfig
from owasp_analyzer.core.models import Finding, ScanMeta, ScanReport, now_iso
from owasp_analyzer.core.registry import ScannerRegistry
from owasp_analyzer.core.util import is_text_file


@dataclass(frozen=True)
class ScanContext:
    target_path: Optional[Path]
    target_url: Optional[str]
    config: AnalyzerConfig
    allow_network: bool
    allow_external_url: bool
    files: List[Path]


def collect_files(root: Path, config: AnalyzerConfig) -> List[Path]:
    out: List[Path] = []
    root = root.resolve()

    for dirpath, dirnames, filenames in os.walk(root):
        # prune dirs
        dirnames[:] = [d for d in dirnames if d not in set(config.exclude_dir_names)]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if config.is_excluded_file(p):
                    continue
                if not p.is_file():
                    continue
                if p.stat().st_size > config.max_file_bytes:
                    continue
                if not is_text_file(p):
                    continue
            except OSError:
                continue
            out.append(p)
            if len(out) >= config.max_files:
                return out
    return out


def run_scan(
    registry: ScannerRegistry,
    config: AnalyzerConfig,
    target_path: Optional[str],
    target_url: Optional[str],
    enable_scanners: Optional[Sequence[str]],
    disable_scanners: Optional[Sequence[str]],
    allow_network: bool,
    allow_external_url: bool,
) -> ScanReport:
    started_at = now_iso()
    path_obj = Path(target_path).resolve() if target_path else None
    files = collect_files(path_obj, config) if path_obj else []

    enabled = registry.resolve_enabled(enable_scanners, disable_scanners)
    ctx = ScanContext(
        target_path=path_obj,
        target_url=target_url,
        config=config,
        allow_network=allow_network,
        allow_external_url=allow_external_url,
        files=files,
    )

    findings: List[Finding] = []
    for scanner in enabled:
        findings.extend(list(scanner.scan(ctx)))

    finished_at = now_iso()
    meta = ScanMeta(
        tool_name="owasp_analyzer",
        tool_version=__version__,
        started_at=started_at,
        finished_at=finished_at,
        target_path=str(path_obj) if path_obj else None,
        target_url=target_url,
        project_name=config.project_name,
        enabled_scanners=[s.scanner_id for s in enabled],
    )
    return ScanReport(meta=meta, findings=findings)
