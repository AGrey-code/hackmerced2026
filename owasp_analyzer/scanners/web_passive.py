from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
import ipaddress
from typing import TYPE_CHECKING, Any, Iterable, Iterator, Optional

from owasp_analyzer.core.models import Evidence, Finding, Location
from owasp_analyzer.core.owasp import get_category
from owasp_analyzer.core.util import stable_finding_id
from owasp_analyzer.scanners.base import Scanner

if TYPE_CHECKING:
    from owasp_analyzer.core.runner import ScanContext


def _header_get(headers: Any, key: str) -> Optional[str]:
    # resp.headers is an email.message.Message-like mapping; keys are case-insensitive.
    v = headers.get(key) if headers is not None else None
    return str(v) if v is not None else None


class PassiveWebScanner(Scanner):
    scanner_id = "web_passive"
    name = "Passive Web Checks"
    description = "Optionally fetches a URL (opt-in) and evaluates security headers/cookie flags."

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        if not ctx.target_url:
            return []
        if not ctx.allow_network:
            # Safety: require explicit opt-in.
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{ctx.target_url}:network_disabled")
            return [
                Finding(
                    finding_id=fid,
                    title="URL provided but network checks disabled",
                    description="Passive web checks are disabled by default to avoid unintended external requests.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="info",
                    confidence="high",
                    scanner_id=self.scanner_id,
                    location=Location(url=ctx.target_url),
                    evidence=Evidence("Run with --allow-network to enable passive web checks."),
                    remediation="Only enable network checks for URLs you control (e.g., localhost/staging). " + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["web", "safety"],
                )
            ]

        if not ctx.allow_external_url and not _is_localhost_url(ctx.target_url):
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{ctx.target_url}:external_blocked")
            return [
                Finding(
                    finding_id=fid,
                    title="External URL blocked by safety policy",
                    description="To avoid fetching external web content by default, only localhost/loopback URLs are allowed unless explicitly overridden.",
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity="info",
                    confidence="high",
                    scanner_id=self.scanner_id,
                    location=Location(url=ctx.target_url),
                    evidence=Evidence("Blocked non-local URL; pass --allow-external-url to override."),
                    remediation="Run web checks only against environments you control; prefer localhost/staging. " + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["web", "safety"],
                )
            ]

        return list(self._scan_url(ctx.target_url, timeout=ctx.config.web.timeout_seconds, max_bytes=ctx.config.web.max_bytes))

    def _scan_url(self, url: str, timeout: int, max_bytes: int) -> Iterator[Finding]:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{url}:bad_scheme")
            yield Finding(
                finding_id=fid,
                title="Unsupported URL scheme",
                description="Only http/https URLs are supported for passive checks.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="info",
                confidence="high",
                scanner_id=self.scanner_id,
                location=Location(url=url),
                evidence=Evidence(f"Unsupported scheme: {parsed.scheme}"),
                remediation="Provide an http(s) URL. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["web"],
            )
            return

        if parsed.scheme == "http":
            cat = get_category("A02")
            fid = stable_finding_id(self.scanner_id, f"{url}:http_scheme")
            yield Finding(
                finding_id=fid,
                title="URL uses plaintext HTTP",
                description="Plain HTTP does not provide confidentiality or integrity for data in transit.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="high",
                confidence="high",
                scanner_id=self.scanner_id,
                location=Location(url=url),
                evidence=Evidence("URL scheme is http"),
                remediation="Use https and redirect HTTP to HTTPS. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["tls", "web"],
            )

        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "owasp-analyzer/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                headers = resp.headers
                # read limited bytes to avoid large downloads
                _ = resp.read(max_bytes)
        except urllib.error.URLError as e:
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{url}:fetch_error")
            yield Finding(
                finding_id=fid,
                title="Failed to fetch URL for passive checks",
                description="Network errors prevent evaluating response headers safely.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="info",
                confidence="high",
                scanner_id=self.scanner_id,
                location=Location(url=url),
                evidence=Evidence(f"Fetch error: {type(e).__name__}: {e}"),
                remediation="Confirm the URL is reachable and consider scanning a local/staging environment. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["web"],
            )
            return

        # Passive header checks
        missing = []
        for hdr in [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
        ]:
            if _header_get(headers, hdr) is None:
                missing.append(hdr)

        if missing:
            cat = get_category("A05")
            fid = stable_finding_id(self.scanner_id, f"{url}:missing_headers:{','.join(missing)}")
            yield Finding(
                finding_id=fid,
                title="Missing recommended security headers",
                description="Common security headers help mitigate XSS, clickjacking, and downgrade attacks.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="medium",
                confidence="medium",
                scanner_id=self.scanner_id,
                location=Location(url=url),
                evidence=Evidence("Missing headers", extra={"missing": missing}),
                remediation="Add the missing headers at the edge (reverse proxy) or application layer. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["headers", "web"],
            )

        set_cookie = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else None
        if set_cookie:
            for idx, cookie in enumerate(set_cookie, start=1):
                lower = cookie.lower()
                problems = []
                if "secure" not in lower and parsed.scheme == "https":
                    problems.append("Secure")
                if "httponly" not in lower:
                    problems.append("HttpOnly")
                if "samesite" not in lower:
                    problems.append("SameSite")
                if problems:
                    cat = get_category("A07")
                    fid = stable_finding_id(self.scanner_id, f"{url}:cookie:{idx}:{','.join(problems)}")
                    yield Finding(
                        finding_id=fid,
                        title="Cookie missing recommended flags",
                        description="Cookies without Secure/HttpOnly/SameSite flags can increase session theft and CSRF risk.",
                        owasp_id=cat.owasp_id,
                        owasp_name=cat.name,
                        severity="medium",
                        confidence="medium",
                        scanner_id=self.scanner_id,
                        location=Location(url=url),
                        evidence=Evidence("Set-Cookie missing flags", extra={"missing": problems, "set_cookie": cookie}),
                        remediation="Set Secure, HttpOnly, and SameSite on session cookies and review cookie scope. "
                        + cat.guidance,
                        references=["https://owasp.org/Top10/"],
                        tags=["cookies", "web"],
                    )


def _is_localhost_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        return False
    host_l = host.lower()
    if host_l in {"localhost", "127.0.0.1", "::1"}:
        return True
    # If host is an IP literal, allow loopback explicitly.
    try:
        ip = ipaddress.ip_address(host_l)
        return bool(ip.is_loopback)
    except ValueError:
        return False
