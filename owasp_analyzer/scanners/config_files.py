from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Iterator

from owasp_analyzer.core.models import Evidence, Finding, Location
from owasp_analyzer.core.owasp import get_category
from owasp_analyzer.core.util import read_snippet, stable_finding_id
from owasp_analyzer.scanners.base import Scanner

if TYPE_CHECKING:
    from owasp_analyzer.core.runner import ScanContext


class ConfigScanner(Scanner):
    scanner_id = "config_files"
    name = "Config Heuristics"
    description = "Checks common configuration files for risky defaults."

    _ENV_KV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$")

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        for p in ctx.files:
            name = p.name.lower()
            if name in {".env", ".env.example", ".env.sample"} or p.suffix.lower() in {".env"}:
                yield from self._scan_env_file(p)
            if name == "dockerfile" or name.endswith(".dockerfile"):
                yield from self._scan_dockerfile(p)
            if name in {"nginx.conf", "default.conf"} or p.suffix.lower() in {".conf"}:
                yield from self._scan_nginx_conf(p)

    def _scan_env_file(self, path: Path) -> Iterator[Finding]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return

        for i, line in enumerate(lines, start=1):
            m = self._ENV_KV_RE.match(line)
            if not m:
                continue
            k = m.group(1).upper()
            v = m.group(2).strip().strip('"').strip("'")
            if k in {"DEBUG", "FLASK_DEBUG"} and v.lower() in {"1", "true", "yes", "on"}:
                cat = get_category("A05")
                key = f"{path}:{i}:debug_true"
                fid = stable_finding_id(self.scanner_id, key)
                yield Finding(
                    finding_id=fid,
                    title="Debug enabled in env file",
                    description="Debug flags in environment configuration can accidentally be enabled in production.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="medium",
                    confidence="high",
                    scanner_id=self.scanner_id,
                    location=Location(path=str(path), line=i, column=1),
                    evidence=Evidence("DEBUG-like flag set to true", read_snippet(path, i)),
                    remediation="Ensure debug is disabled in production configs and enforced by deployment checks. " + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["config", "debug"],
                )
            if k in {"SECRET_KEY", "JWT_SECRET", "API_KEY", "PASSWORD"} and v and v.lower() not in {
                "changeme",
                "change-me",
                "default",
                "example",
                "password",
            }:
                # Even if this is an example file, it's useful evidence.
                cat = get_category("A07")
                key = f"{path}:{i}:secret_present"
                fid = stable_finding_id(self.scanner_id, key)
                yield Finding(
                    finding_id=fid,
                    title="Secret-like value in env file",
                    description="Secrets stored in plaintext files are at risk of being committed or leaked.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="high",
                    confidence="medium",
                    scanner_id=self.scanner_id,
                    location=Location(path=str(path), line=i, column=1),
                    evidence=Evidence("Secret-like key present", read_snippet(path, i), extra={"key": k}),
                    remediation="Store secrets in a secrets manager or secure environment injection; avoid committing env files. "
                    + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["config", "secrets"],
                )

    def _scan_dockerfile(self, path: Path) -> Iterator[Finding]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        seen_user = False
        for i, line in enumerate(lines, start=1):
            if line.strip().upper().startswith("USER "):
                seen_user = True
                if line.strip().upper() in {"USER ROOT", "USER 0"}:
                    cat = get_category("A05")
                    key = f"{path}:{i}:user_root"
                    fid = stable_finding_id(self.scanner_id, key)
                    yield Finding(
                        finding_id=fid,
                        title="Container runs as root",
                        description="Running containers as root increases blast radius if compromised.",
                        owasp_id=cat.owasp_id,
                        owasp_name=cat.name,
                        severity="medium",
                        confidence="high",
                        scanner_id=self.scanner_id,
                        location=Location(path=str(path), line=i, column=1),
                        evidence=Evidence("Dockerfile sets USER root", read_snippet(path, i)),
                        remediation="Use a non-root USER and least-privilege filesystem permissions. " + cat.guidance,
                        references=["https://owasp.org/Top10/"],
                        tags=["docker", "config"],
                    )
        if not seen_user:
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{path}:missing_user")
            yield Finding(
                finding_id=fid,
                title="Dockerfile missing USER directive",
                description="Without an explicit USER, images often run as root by default.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="low",
                confidence="medium",
                scanner_id=self.scanner_id,
                location=Location(path=str(path), line=1, column=1),
                evidence=Evidence("No USER directive found"),
                remediation="Add a non-root USER to the image and drop capabilities where possible. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["docker", "config"],
            )

    def _scan_nginx_conf(self, path: Path) -> Iterator[Finding]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        # Very lightweight heuristics; we avoid pretending to parse full nginx syntax.
        for i, line in enumerate(lines, start=1):
            if "add_header" in line and "Strict-Transport-Security" in line:
                return
        # If it's nginx-ish but we don't see HSTS header added, flag as an info.
        cat = get_category("A05")
        fid = stable_finding_id(self.scanner_id, f"{path}:missing_hsts")
        yield Finding(
            finding_id=fid,
            title="Possible missing HSTS header in web config",
            description="HSTS helps enforce HTTPS and reduce SSL stripping risk.",
            owasp_id=cat.owasp_id,
            owasp_name=cat.name,
            severity="info",
            confidence="low",
            scanner_id=self.scanner_id,
            location=Location(path=str(path), line=1, column=1),
            evidence=Evidence("No Strict-Transport-Security header found in this config"),
            remediation="If serving HTTPS, add Strict-Transport-Security with an appropriate max-age and includeSubDomains. "
            + cat.guidance,
            references=["https://owasp.org/Top10/"],
            tags=["headers", "config"],
        )
