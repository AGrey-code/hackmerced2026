from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


@dataclass(frozen=True)
class WebConfig:
    timeout_seconds: int = 7
    max_bytes: int = 200_000


@dataclass(frozen=True)
class AnalyzerConfig:
    project_name: str = "target"
    max_files: int = 5000
    max_file_bytes: int = 1_048_576
    exclude_dir_names: List[str] = field(
        default_factory=lambda: [
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "dist",
            "build",
            "__pycache__",
        ]
    )
    exclude_file_globs: List[str] = field(
        default_factory=lambda: [
            "*.min.js",
            "*.map",
            "*.png",
            "*.jpg",
            "*.jpeg",
            "*.gif",
            "*.pdf",
        ]
    )
    web: WebConfig = WebConfig()

    def is_excluded_file(self, path: Path) -> bool:
        name = path.name
        for pat in self.exclude_file_globs:
            if fnmatch.fnmatch(name, pat):
                return True
        return False


def load_config(path: Optional[str]) -> AnalyzerConfig:
    if not path:
        return AnalyzerConfig()

    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    web_raw = raw.get("web", {}) if isinstance(raw, dict) else {}

    web = WebConfig(
        timeout_seconds=int(web_raw.get("timeout_seconds", 7)),
        max_bytes=int(web_raw.get("max_bytes", 200_000)),
    )
    return AnalyzerConfig(
        project_name=str(raw.get("project_name", "target")),
        max_files=int(raw.get("max_files", 5000)),
        max_file_bytes=int(raw.get("max_file_bytes", 1_048_576)),
        exclude_dir_names=list(raw.get("exclude_dir_names", AnalyzerConfig().exclude_dir_names)),
        exclude_file_globs=list(raw.get("exclude_file_globs", AnalyzerConfig().exclude_file_globs)),
        web=web,
    )
