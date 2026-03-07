from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from secscan.models import Finding, POC


@dataclass
class CrawlPage:
    url: str
    status: int
    body: str
    headers: dict[str, str]


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in {"a", "link", "script", "form"}:
            return
        lookup = dict(attrs)
        if tag == "form":
            val = lookup.get("action")
        else:
            val = lookup.get("href") or lookup.get("src")
        if val:
            self.links.add(val)


def run_web_checks(base_url: str, max_pages: int = 20) -> list[Finding]:
    findings: list[Finding] = []
    pages = _crawl(base_url, max_pages=max_pages)
    if not pages:
        return [
            Finding(
                id="WEB-UNREACHABLE",
                title="Target website unreachable",
                category="availability",
                severity="high",
                url=base_url,
                evidence=["Crawler could not retrieve the initial page"],
                poc=POC(
                    preconditions=[],
                    steps=[f"Run `curl -i {base_url}` from a host with access"],
                    expected="HTTP response is returned",
                    actual="Connection failed or timed out",
                ),
                confidence=0.99,
                scanner="web",
            )
        ]

    findings.extend(_check_headers(base_url, pages[0]))
    findings.extend(_check_sensitive_paths(base_url))
    findings.extend(_check_reflection(pages))
    findings.extend(_check_guessable_ids(pages))
    return findings


def _req(url: str, method: str = "GET", timeout: int = 5) -> CrawlPage | None:
    request = Request(url, method=method, headers={"User-Agent": "secscan/0.1"})
    try:
        with urlopen(request, timeout=timeout) as resp:
            body_bytes = resp.read(250_000)
            body = body_bytes.decode("utf-8", errors="ignore")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return CrawlPage(url=url, status=resp.status, body=body, headers=headers)
    except HTTPError as err:
        body = err.read(150_000).decode("utf-8", errors="ignore")
        headers = {k.lower(): v for k, v in err.headers.items()}
        return CrawlPage(url=url, status=err.code, body=body, headers=headers)
    except (URLError, TimeoutError, ValueError):
        return None


def _crawl(base_url: str, max_pages: int) -> list[CrawlPage]:
    normalized_base = _normalize_url(base_url)
    origin = urlparse(normalized_base)

    seen: set[str] = set()
    queue = [normalized_base]
    pages: list[CrawlPage] = []

    while queue and len(pages) < max_pages:
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)

        page = _req(current)
        if not page:
            continue
        pages.append(page)

        if "text/html" not in page.headers.get("content-type", ""):
            continue

        parser = LinkParser()
        parser.feed(page.body)
        for raw_link in parser.links:
            candidate = _normalize_url(urljoin(current, raw_link))
            parsed = urlparse(candidate)
            if parsed.scheme not in {"http", "https"}:
                continue
            if parsed.netloc != origin.netloc:
                continue
            if candidate not in seen:
                queue.append(candidate)

    return pages


def _normalize_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    path = parsed.path or "/"
    return urlunparse((scheme, parsed.netloc, path, "", parsed.query, ""))


def _mk_web_id(kind: str, value: str) -> str:
    return f"WEB-{kind}-{hashlib.sha1(value.encode('utf-8')).hexdigest()[:6]}"


def _check_headers(base_url: str, page: CrawlPage) -> list[Finding]:
    required = {
        "content-security-policy": "Mitigates XSS/data injection",
        "x-frame-options": "Mitigates clickjacking",
        "x-content-type-options": "Prevents MIME sniffing",
        "strict-transport-security": "Enforces HTTPS transport",
    }
    missing = [k for k in required if k not in page.headers]
    if not missing:
        return []

    evidence = [f"Missing security header: {h}" for h in missing]
    evidence.append(f"Checked URL: {base_url}")
    return [
        Finding(
            id=_mk_web_id("HDR", base_url + ":" + ",".join(missing)),
            title="Missing recommended HTTP security headers",
            category="headers",
            severity="medium",
            url=page.url,
            evidence=evidence,
            poc=POC(
                preconditions=[],
                steps=[f"Run `curl -I {page.url}`", "Inspect response headers"],
                expected="All baseline security headers are present",
                actual="One or more security headers are missing",
            ),
            confidence=0.96,
            scanner="web",
        )
    ]


def _check_sensitive_paths(base_url: str) -> list[Finding]:
    paths = [
        "/.env",
        "/admin",
        "/debug",
        "/actuator/health",
        "/server-status",
        "/phpinfo.php",
    ]
    findings: list[Finding] = []
    for path in paths:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        page = _req(url)
        if not page:
            continue
        if page.status not in {200, 401, 403}:
            continue
        if page.status == 200 and ("not found" in page.body.lower() or "404" in page.body.lower()):
            continue

        findings.append(
            Finding(
                id=_mk_web_id("PATH", url),
                title=f"Potentially exposed sensitive endpoint: {path}",
                category="exposure",
                severity="high" if page.status == 200 else "medium",
                url=url,
                evidence=[
                    f"Received HTTP {page.status} for sensitive path probe",
                    f"Response body sample: {html.escape(page.body[:120])}",
                ],
                poc=POC(
                    preconditions=[],
                    steps=[f"Run `curl -i {url}`"],
                    expected="Endpoint should be inaccessible or absent",
                    actual=f"Endpoint returned HTTP {page.status}",
                ),
                confidence=0.9 if page.status == 200 else 0.7,
                scanner="web",
            )
        )
    return findings


def _check_reflection(pages: list[CrawlPage]) -> list[Finding]:
    findings: list[Finding] = []
    marker = "secscan_probe_90210"

    for page in pages:
        parsed = urlparse(page.url)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not query_pairs:
            continue

        probe_pairs = [(k, marker) for k, _ in query_pairs]
        probe_query = urlencode(probe_pairs)
        probe_url = urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, "", probe_query, "")
        )
        probe_page = _req(probe_url)
        if not probe_page or probe_page.status >= 500:
            continue

        if marker in probe_page.body:
            findings.append(
                Finding(
                    id=_mk_web_id("REFL", probe_url),
                    title="Reflected input detected in HTTP response",
                    category="xss",
                    severity="medium",
                    url=probe_url,
                    evidence=[
                        "Injected marker appears in response body",
                        f"Original URL: {page.url}",
                    ],
                    poc=POC(
                        preconditions=[],
                        steps=[
                            f"Request `{probe_url}`",
                            "Search response body for the marker value",
                        ],
                        expected="Input is encoded/sanitized or omitted",
                        actual="Input marker is reflected in response",
                    ),
                    confidence=0.76,
                    scanner="web",
                )
            )
    return findings


def _check_guessable_ids(pages: list[CrawlPage]) -> list[Finding]:
    findings: list[Finding] = []
    id_regex = re.compile(r"/(\d{1,9})(/|$)")

    for page in pages:
        match = id_regex.search(urlparse(page.url).path)
        if not match:
            continue

        original_id = int(match.group(1))
        alternate_id = original_id + 1
        alt_url = page.url.replace(f"/{original_id}", f"/{alternate_id}", 1)
        alt_page = _req(alt_url)
        if not alt_page:
            continue

        if page.status == 200 and alt_page.status == 200:
            delta = abs(len(page.body) - len(alt_page.body))
            if delta < 150 and len(page.body) > 0:
                findings.append(
                    Finding(
                        id=_mk_web_id("IDOR", alt_url),
                        title="Potential IDOR pattern on sequential object IDs",
                        category="idor",
                        severity="medium",
                        url=page.url,
                        evidence=[
                            f"Original URL {page.url} and alternate URL {alt_url} both returned 200",
                            "Response sizes are very similar; verify authorization manually",
                        ],
                        poc=POC(
                            preconditions=["Valid authenticated session if endpoint requires auth"],
                            steps=[
                                f"Fetch `{page.url}`",
                                f"Fetch `{alt_url}` with same session",
                                "Compare ownership identifiers in both responses",
                            ],
                            expected="Alternate object should be denied unless owned",
                            actual="Alternate ID appears accessible with same session",
                        ),
                        confidence=0.64,
                        scanner="web",
                    )
                )
    return findings


def summarize_web_target(base_url: str) -> str:
    payload = {"target": base_url}
    return json.dumps(payload)
