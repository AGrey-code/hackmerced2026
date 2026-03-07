from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


Severity = str  # "info" | "low" | "medium" | "high" | "critical"
Confidence = str  # "low" | "medium" | "high"


@dataclass(frozen=True)
class Location:
    path: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    url: Optional[str] = None


@dataclass(frozen=True)
class Evidence:
    message: str
    snippet: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    finding_id: str
    title: str
    description: str
    owasp_id: str  # A01..A10
    owasp_name: str
    severity: Severity
    confidence: Confidence
    scanner_id: str
    location: Location
    evidence: Evidence
    remediation: str
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanMeta:
    tool_name: str
    tool_version: str
    started_at: str
    finished_at: str
    target_path: Optional[str]
    target_url: Optional[str]
    project_name: str
    enabled_scanners: List[str]


@dataclass(frozen=True)
class ScanReport:
    meta: ScanMeta
    findings: List[Finding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "meta": asdict(self.meta),
            "findings": [f.to_dict() for f in self.findings],
        }


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
