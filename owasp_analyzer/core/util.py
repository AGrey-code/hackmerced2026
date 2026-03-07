from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable, Optional, Tuple


def stable_finding_id(scanner_id: str, key: str) -> str:
    h = hashlib.sha256(f"{scanner_id}:{key}".encode("utf-8")).hexdigest()[:12]
    return f"{scanner_id}-{h}"


def read_snippet(path: Path, line: int, context: int = 2, max_chars: int = 400) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    lines = text.splitlines()
    i = max(1, line)
    start = max(1, i - context)
    end = min(len(lines), i + context)
    out = []
    for ln in range(start, end + 1):
        prefix = ">" if ln == i else " "
        out.append(f"{prefix}{ln:4d}: {lines[ln-1]}")
    snippet = "\n".join(out)
    if len(snippet) > max_chars:
        return snippet[: max_chars - 3] + "..."
    return snippet


def is_text_file(path: Path) -> bool:
    # Heuristic: reject null bytes in first chunk
    try:
        with path.open("rb") as f:
            chunk = f.read(4096)
    except OSError:
        return False
    return b"\x00" not in chunk
