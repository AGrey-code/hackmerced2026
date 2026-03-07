from __future__ import annotations

import hashlib
import re
from pathlib import Path

from secscan.models import Finding, Location, POC
from secscan.route_inventory import RouteRef


SUPPORTED_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".py"}
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".git", "dist", "build"}


def _make_id(category: str, file_path: str, line: int) -> str:
    digest = hashlib.sha1(f"{category}:{file_path}:{line}".encode("utf-8")).hexdigest()[:6]
    return f"{category.upper()}-{digest}"


def _severity_from_conf(confidence: float) -> str:
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.65:
        return "medium"
    return "low"


def run_static_checks(target_path: str, routes: list[RouteRef]) -> list[Finding]:
    findings: list[Finding] = []
    route_index = _build_route_index(routes)

    for file_path in Path(target_path).rglob("*"):
        if not file_path.is_file() or file_path.suffix not in SUPPORTED_EXTENSIONS:
            continue
        if any(part.startswith(".") for part in file_path.parts):
            continue
        if any(part in SKIP_DIRS for part in file_path.parts):
            continue

        try:
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        findings.extend(_check_sql_injection(file_path, lines, route_index))
        findings.extend(_check_command_injection(file_path, lines, route_index))
        findings.extend(_check_ssrf(file_path, lines, route_index))
        findings.extend(_check_reflected_xss(file_path, lines, route_index))
        findings.extend(_check_idor(file_path, lines, route_index))

    return findings


def _build_route_index(routes: list[RouteRef]) -> dict[str, list[RouteRef]]:
    by_file: dict[str, list[RouteRef]] = {}
    for route in routes:
        by_file.setdefault(route.file, []).append(route)
    return by_file


def _nearest_route(file_routes: list[RouteRef], line: int) -> RouteRef | None:
    if not file_routes:
        return None
    earlier = [route for route in file_routes if route.line <= line]
    if earlier:
        return max(earlier, key=lambda r: r.line)
    return min(file_routes, key=lambda r: abs(r.line - line))


def _window_text(lines: list[str], idx: int, radius: int = 3) -> str:
    start = max(0, idx - radius - 1)
    end = min(len(lines), idx + radius)
    return "\n".join(lines[start:end])


def _mk_finding(
    *,
    category: str,
    title: str,
    file_path: Path,
    line: int,
    evidence: list[str],
    preconditions: list[str],
    steps: list[str],
    expected: str,
    actual: str,
    confidence: float,
    route: RouteRef | None,
) -> Finding:
    return Finding(
        id=_make_id(category, str(file_path), line),
        title=title,
        category=category,
        severity=_severity_from_conf(confidence),
        location=Location(file=str(file_path), line=line),
        route=f"{route.method} {route.path}" if route else None,
        evidence=evidence,
        poc=POC(
            preconditions=preconditions,
            steps=steps,
            expected=expected,
            actual=actual,
        ),
        confidence=confidence,
        scanner="static",
    )


def _check_sql_injection(
    file_path: Path, lines: list[str], route_index: dict[str, list[RouteRef]]
) -> list[Finding]:
    results: list[Finding] = []
    file_routes = route_index.get(str(file_path), [])

    sql_pattern = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
    dynamic_pattern = re.compile(r"(\+|f['\"]|format\(|%\()", re.IGNORECASE)
    untrusted_pattern = re.compile(r"(req\.|request\.|input\(|query|params|body)", re.IGNORECASE)
    execute_pattern = re.compile(r"\b(query|execute)\s*\(", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        if not execute_pattern.search(line):
            continue
        context = _window_text(lines, idx, radius=3)
        if sql_pattern.search(context) and dynamic_pattern.search(context) and untrusted_pattern.search(context):
            route = _nearest_route(file_routes, idx)
            conf = 0.9 if route else 0.75
            results.append(
                _mk_finding(
                    category="sqli",
                    title="Possible SQL Injection via dynamic query construction",
                    file_path=file_path,
                    line=idx,
                    evidence=[
                        "Query appears to concatenate untrusted input directly into SQL",
                        f"Code line: {line.strip()[:180]}",
                    ],
                    preconditions=["Endpoint reachable", "Database-backed query path"],
                    steps=[
                        "Call endpoint with payload like `' OR 1=1--` in the query parameter",
                        "Compare result set against expected single-record behavior",
                    ],
                    expected="Input should be parameterized and rejected/escaped",
                    actual="Dynamic SQL string may change query semantics",
                    confidence=conf,
                    route=route,
                )
            )

    return results


def _check_command_injection(
    file_path: Path, lines: list[str], route_index: dict[str, list[RouteRef]]
) -> list[Finding]:
    results: list[Finding] = []
    file_routes = route_index.get(str(file_path), [])
    sink_pattern = re.compile(r"\b(os\.system|subprocess\.(run|Popen|call)|exec\()")
    untrusted = re.compile(r"req\.|request\.|argv|input\(|params|query", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        if not sink_pattern.search(line):
            continue
        context = _window_text(lines, idx, radius=3)
        if untrusted.search(context):
            route = _nearest_route(file_routes, idx)
            conf = 0.92 if "shell=True" in line else 0.78
            if route:
                conf += 0.05
            results.append(
                _mk_finding(
                    category="cmdi",
                    title="Possible Command Injection through shell execution",
                    file_path=file_path,
                    line=idx,
                    evidence=[
                        "Potential shell execution sink receives user-controlled data",
                        f"Code line: {line.strip()[:180]}",
                    ],
                    preconditions=["Route accepts attacker-controlled input"],
                    steps=[
                        "Send harmless token separator payload (for example, `test;echo secscan`) in input",
                        "Observe command output, logs, or side effects",
                    ],
                    expected="Input should be strictly validated and shell not used",
                    actual="Shell command may interpret attacker-supplied tokens",
                    confidence=min(conf, 0.98),
                    route=route,
                )
            )

    return results


def _check_ssrf(
    file_path: Path, lines: list[str], route_index: dict[str, list[RouteRef]]
) -> list[Finding]:
    results: list[Finding] = []
    file_routes = route_index.get(str(file_path), [])
    fetch_pattern = re.compile(r"\b(requests\.(get|post)|fetch\(|axios\.|urllib\.request)")
    url_from_user = re.compile(r"(req\.|request\.|query|params|body).*(url|uri|target)", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        if not fetch_pattern.search(line):
            continue
        context = _window_text(lines, idx, radius=4)
        if url_from_user.search(context):
            route = _nearest_route(file_routes, idx)
            conf = 0.87 if route else 0.7
            results.append(
                _mk_finding(
                    category="ssrf",
                    title="Possible SSRF from user-controlled URL fetch",
                    file_path=file_path,
                    line=idx,
                    evidence=[
                        "Outbound request appears to use user-controlled URL",
                        f"Code line: {line.strip()[:180]}",
                    ],
                    preconditions=["Endpoint allows URL input"],
                    steps=[
                        "Submit URL to internal-looking host (for example, `http://127.0.0.1:80`)",
                        "Check whether application performs the request",
                    ],
                    expected="Allowlist/denylist and network egress controls should block internal hosts",
                    actual="Application may reach internal or restricted network targets",
                    confidence=conf,
                    route=route,
                )
            )

    return results


def _check_reflected_xss(
    file_path: Path, lines: list[str], route_index: dict[str, list[RouteRef]]
) -> list[Finding]:
    results: list[Finding] = []
    file_routes = route_index.get(str(file_path), [])
    reflect_pattern = re.compile(
        r"\b(res\.send|res\.write|render\(|innerHTML\s*=|render_template_string\(|return\s+f['\"])",
        re.IGNORECASE,
    )
    untrusted = re.compile(r"req\.(query|params|body)|request\.(GET|POST|args)|location\.search", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        if not reflect_pattern.search(line):
            continue
        context = _window_text(lines, idx, radius=3)
        if untrusted.search(context):
            route = _nearest_route(file_routes, idx)
            conf = 0.84 if route else 0.68
            results.append(
                _mk_finding(
                    category="xss",
                    title="Possible reflected or DOM XSS",
                    file_path=file_path,
                    line=idx,
                    evidence=[
                        "User input appears to flow into HTML response or DOM sink",
                        f"Code line: {line.strip()[:180]}",
                    ],
                    preconditions=["Route or page reflects attacker-controlled parameter"],
                    steps=[
                        "Pass marker payload like `<secscan-xss>` in query string parameter",
                        "Inspect response/DOM for unsanitized reflection",
                    ],
                    expected="Payload should be encoded/escaped before rendering",
                    actual="Payload may be reflected without output encoding",
                    confidence=conf,
                    route=route,
                )
            )

    return results


def _check_idor(
    file_path: Path, lines: list[str], route_index: dict[str, list[RouteRef]]
) -> list[Finding]:
    results: list[Finding] = []
    file_routes = route_index.get(str(file_path), [])
    object_lookup = re.compile(r"\b(findById|getById|where\(.*id|SELECT.*WHERE.*id)", re.IGNORECASE)
    auth_check = re.compile(r"\b(auth|authorize|ownership|owner|hasPermission|is_admin|isAdmin)", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        if not object_lookup.search(line):
            continue
        neighborhood = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 3)])
        if auth_check.search(neighborhood):
            continue
        route = _nearest_route(file_routes, idx)
        if route and (":id" in route.path or "<id>" in route.path or "{id}" in route.path):
            conf = 0.82
        else:
            conf = 0.62
        results.append(
            _mk_finding(
                category="idor",
                title="Possible IDOR due to object lookup without nearby ownership check",
                file_path=file_path,
                line=idx,
                evidence=[
                    "Object is loaded by identifier without an obvious authorization check nearby",
                    f"Code line: {line.strip()[:180]}",
                ],
                preconditions=["At least two user accounts with different object ownership"],
                steps=[
                    "Authenticate as user A and request object ID owned by user B",
                    "Compare authorization behavior and response body",
                ],
                expected="Server should deny access (403/404)",
                actual="Server may return unauthorized object data",
                confidence=conf,
                route=route,
            )
        )

    return results
