from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Dict, Iterable, Iterator, List, Optional, Tuple

from owasp_analyzer.core.models import Evidence, Finding, Location
from owasp_analyzer.core.owasp import get_category
from owasp_analyzer.core.util import read_snippet, stable_finding_id
from owasp_analyzer.scanners.base import Scanner

if TYPE_CHECKING:
    from owasp_analyzer.core.runner import ScanContext


class StaticCodeScanner(Scanner):
    scanner_id = "static_code"
    name = "Static Code Heuristics"
    description = "Finds risky patterns in source code (defensive-only heuristics)."

    _PY_RULES: List[Tuple[str, re.Pattern[str], str, str, str, str]] = [
        (
            "py_eval_exec",
            re.compile(r"\b(eval|exec)\s*\("),
            "Use of eval/exec",
            "Dynamic code execution can lead to injection and remote code execution.",
            "A03",
            "Replace eval/exec with safe parsing/dispatch; avoid executing user-controlled strings.",
        ),
        (
            "py_pickle_loads",
            re.compile(r"\bpickle\.(loads|load)\s*\("),
            "Unsafe deserialization via pickle",
            "Untrusted pickle data can execute arbitrary code during deserialization.",
            "A08",
            "Do not deserialize untrusted data with pickle; use safe formats (JSON) and validate schema.",
        ),
        (
            "py_shell_true",
            re.compile(r"\bshell\s*=\s*True"),
            "subprocess with shell=True",
            "shell=True increases command injection risk when inputs are constructed dynamically.",
            "A03",
            "Avoid shell=True; pass argument arrays and validate/escape inputs.",
        ),
        (
            "py_sql_concat",
            re.compile(r"\bexecute\s*\(\s*f?\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\""),
            "Potential SQL built from string",
            "SQL built via string formatting/concatenation can enable SQL injection.",
            "A03",
            "Use parameterized queries (placeholders) and avoid f-strings for SQL.",
        ),
        (
            "py_debug_true",
            re.compile(r"\bdebug\s*=\s*True"),
            "Debug mode enabled",
            "Debug mode can expose sensitive information and unsafe debug consoles.",
            "A05",
            "Disable debug in production; gate debug behind environment-based config.",
        ),
        (
            "py_verify_false",
            re.compile(r"\bverify\s*=\s*False"),
            "TLS verification disabled",
            "Disabling certificate verification defeats TLS protections.",
            "A02",
            "Never set verify=False; install correct CA bundles or fix TLS configuration.",
        ),
    ]

    _SECRET_RE = re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    )

    _JS_RULES: List[Tuple[str, re.Pattern[str], str, str, str, str]] = [
        (
            "js_eval",
            re.compile(r"\beval\s*\("),
            "Use of eval()",
            "Dynamic evaluation in JavaScript can lead to injection.",
            "A03",
            "Avoid eval; use safe parsers and structured data.",
        ),
        (
            "js_innerhtml",
            re.compile(r"\.innerHTML\s*="),
            "Assignment to innerHTML",
            "Writing to innerHTML with untrusted data can enable DOM XSS.",
            "A03",
            "Prefer textContent or safe templating; sanitize untrusted HTML.",
        ),
        (
            "js_document_write",
            re.compile(r"\bdocument\.write\s*\("),
            "Use of document.write()",
            "document.write can enable XSS and breaks modern security controls.",
            "A03",
            "Avoid document.write; use DOM APIs with safe encoding.",
        ),
    ]

    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        for p in ctx.files:
            suffix = p.suffix.lower()
            if suffix in {".py"}:
                yield from self._scan_text_rules(p, self._PY_RULES, severity="high")
                yield from self._scan_python_secrets(p)
            elif suffix in {".js", ".ts", ".jsx", ".tsx"}:
                yield from self._scan_text_rules(p, self._JS_RULES, severity="medium")

    def _scan_text_rules(
        self,
        path: Path,
        rules: List[Tuple[str, re.Pattern[str], str, str, str, str]],
        severity: str,
    ) -> Iterator[Finding]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        lines = text.splitlines()
        for i, line in enumerate(lines, start=1):
            for rule_key, pat, title, desc, owasp_id, remediation in rules:
                if not pat.search(line):
                    continue
                cat = get_category(owasp_id)
                key = f"{path}:{i}:{rule_key}"
                fid = stable_finding_id(self.scanner_id, key)
                ev = Evidence(
                    message=f"Matched rule {rule_key} on line {i}",
                    snippet=read_snippet(path, i),
                    extra={"rule": rule_key},
                )
                yield Finding(
                    finding_id=fid,
                    title=title,
                    description=desc,
                    owasp_id=cat.owasp_id,
                    owasp_name=cat.name,
                    severity=severity,
                    confidence="medium",
                    scanner_id=self.scanner_id,
                    location=Location(path=str(path), line=i, column=1),
                    evidence=ev,
                    remediation=remediation + " " + cat.guidance,
                    references=["https://owasp.org/Top10/"],
                    tags=["heuristic", rule_key],
                )

    def _scan_python_secrets(self, path: Path) -> Iterator[Finding]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for m in self._SECRET_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            cat = get_category("A07")
            key = f"{path}:{line}:py_secret"
            fid = stable_finding_id(self.scanner_id, key)
            ev = Evidence(
                message="Potential hardcoded secret-like assignment",
                snippet=read_snippet(path, line),
                extra={"match": m.group(0)[:80]},
            )
            yield Finding(
                finding_id=fid,
                title="Potential hardcoded secret",
                description="Hardcoded secrets can lead to account takeover and compromised environments.",
                owasp_id=cat.owasp_id,
                owasp_name=cat.name,
                severity="high",
                confidence="low",
                scanner_id=self.scanner_id,
                location=Location(path=str(path), line=line, column=1),
                evidence=ev,
                remediation="Move secrets to a secrets manager or environment variables; rotate any exposed values. " + cat.guidance,
                references=["https://owasp.org/Top10/"],
                tags=["secrets", "heuristic"],
            )
