from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class Location:
    file: str
    line: int


@dataclass
class POC:
    preconditions: list[str]
    steps: list[str]
    expected: str
    actual: str


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    location: Location | None = None
    route: str | None = None
    url: str | None = None
    evidence: list[str] = field(default_factory=list)
    poc: POC | None = None
    confidence: float = 0.5
    scanner: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["confidence"] = round(float(self.confidence), 2)
        return payload


@dataclass
class ScanContext:
    target_path: str
    target_url: str | None
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
