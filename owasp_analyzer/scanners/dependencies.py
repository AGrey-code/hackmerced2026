from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Iterator, List

from owasp_analyzer.core.models import Evidence, Finding, Location
from owasp_analyzer.core.owasp import get_category
from owasp_analyzer.core.util import read_snippet, stable_finding_id
from owasp_analyzer.scanners.base import Scanner

if TYPE_CHECKING:
    from owasp_analyzer.core.runner import ScanContext


class DependencyScanner(Scanner):
    scanner_id = "dependencies"
    name = "Dependency Hygiene"
    description = "Checks dependency files for pinning and risky sources (no CVE database)."

    _REQ_LINE_RE = re.compile(r"^\s*([^#\s]+)")

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        for p in ctx.files:
            name = p.name.lower()
            if name in {"requirements.txt", "requirements-dev.txt", "requirements-prod.txt"}:
                yield from self._scan_requirements(p)
            if name == "package.json":
                yield from self._scan_package_json_placeholder(p)

    def _scan_requirements(self, path: Path) -> Iterator[Finding]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return

        for i, line in enumerate(lines, start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue

            # VCS / URL / local paths
            if any(tok in s for tok in ("git+", "http://", "https://")) or s.startswith(("-e ", "../", "./")):
                cat = get_category("A08")
                fid = stable_finding_id(self.scanner_id, f"{path}:{i}:untrusted_source")
                yield Finding(
                    finding_id=fid,
                    title="Non-standard dependency source",
                    description="Dependencies sourced from VCS/URLs/paths can bypass normal integrity and provenance controls.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="medium",
                    confidence="medium",
                    scanner_id=self.scanner_id,
                    location=Location(path=str(path), line=i, column=1),
                    evidence=Evidence("Requirement uses VCS/URL/path source", read_snippet(path, i)),
                    remediation="Prefer pinned versions from trusted registries; verify integrity and review supply-chain controls. "
                    + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["deps", "supply-chain"],
                )
                continue

            # Pinning: if not using == or ~= or <= etc., call out
            if not any(op in s for op in ("==", "~=", ">=", "<=", ">", "<")):
                cat = get_category("A06")
                fid = stable_finding_id(self.scanner_id, f"{path}:{i}:unpinned")
                yield Finding(
                    finding_id=fid,
                    title="Unpinned dependency version",
                    description="Unpinned dependencies can pull unexpected versions with breaking changes or vulnerabilities.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="low",
                    confidence="high",
                    scanner_id=self.scanner_id,
                    location=Location(path=str(path), line=i, column=1),
                    evidence=Evidence("Requirement appears unpinned", read_snippet(path, i)),
                    remediation="Pin dependency versions (e.g., ==) and update intentionally on a schedule. " + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["deps", "pinning"],
                )

    def _scan_package_json_placeholder(self, path: Path) -> Iterator[Finding]:
        # stdlib-only MVP: we avoid parsing full JS dependency graphs.
        cat = get_category("A06")
        fid = stable_finding_id(self.scanner_id, f"{path}:package_json_present")
        yield Finding(
            finding_id=fid,
            title="package.json detected (dependency review recommended)",
            description="Review JavaScript dependencies for outdated/vulnerable components and lockfile use.",
            owasp_id=cat.owasp_id,
            owasp_name=cat.name,
            severity="info",
            confidence="low",
            scanner_id=self.scanner_id,
            location=Location(path=str(path), line=1, column=1),
            evidence=Evidence("package.json present"),
            remediation="Ensure lockfiles are used (package-lock/yarn.lock/pnpm-lock) and update dependencies regularly. "
            + cat.guidance,
            references=["https://owasp.org/Top10/"],
            tags=["deps", "js"],
        )
