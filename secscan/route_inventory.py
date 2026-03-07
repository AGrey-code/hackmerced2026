from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass
class RouteRef:
    method: str
    path: str
    file: str
    line: int


_EXPRESS_ROUTE = re.compile(
    r"\b(app|router)\.(get|post|put|patch|delete|all)\s*\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_FASTAPI_ROUTE = re.compile(
    r"@(?:\w+\.)?(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_FLASK_ROUTE = re.compile(r"@\w+\.route\s*\(\s*['\"]([^'\"]+)['\"]")
_DJANGO_PATH = re.compile(r"\bpath\s*\(\s*['\"]([^'\"]+)['\"]")


SUPPORTED_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".py"}
DEFAULT_SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".git", "dist", "build", "out"}


def discover_routes(target_path: str, exclude_dirs: set[str] | None = None) -> list[RouteRef]:
    root = Path(target_path)
    routes: list[RouteRef] = []
    skip_dirs = DEFAULT_SKIP_DIRS | (exclude_dirs or set())

    for file_path in root.rglob("*"):
        if not file_path.is_file() or file_path.suffix not in SUPPORTED_EXTENSIONS:
            continue
        if any(part.startswith(".") for part in file_path.parts):
            continue
        if any(part in skip_dirs for part in file_path.parts):
            continue

        try:
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        for lineno, line in enumerate(lines, start=1):
            for m in _EXPRESS_ROUTE.finditer(line):
                routes.append(
                    RouteRef(
                        method=m.group(2).upper(),
                        path=m.group(3),
                        file=str(file_path),
                        line=lineno,
                    )
                )

            for m in _FASTAPI_ROUTE.finditer(line):
                routes.append(
                    RouteRef(
                        method=m.group(1).upper(),
                        path=m.group(2),
                        file=str(file_path),
                        line=lineno,
                    )
                )

            for m in _FLASK_ROUTE.finditer(line):
                routes.append(
                    RouteRef(
                        method="ANY",
                        path=m.group(1),
                        file=str(file_path),
                        line=lineno,
                    )
                )

            for m in _DJANGO_PATH.finditer(line):
                routes.append(
                    RouteRef(
                        method="ANY",
                        path="/" + m.group(1).lstrip("/"),
                        file=str(file_path),
                        line=lineno,
                    )
                )

    dedup: dict[tuple[str, str, str, int], RouteRef] = {}
    for route in routes:
        dedup[(route.method, route.path, route.file, route.line)] = route
    return sorted(dedup.values(), key=lambda r: (r.file, r.line))
