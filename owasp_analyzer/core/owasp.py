from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class OwaspCategory:
    owasp_id: str
    name: str
    guidance: str


OWASP_TOP10_2021: Dict[str, OwaspCategory] = {
    "A01": OwaspCategory(
        "A01",
        "Broken Access Control",
        "Enforce server-side authorization checks, deny-by-default, and validate ownership/roles for every sensitive action.",
    ),
    "A02": OwaspCategory(
        "A02",
        "Cryptographic Failures",
        "Use TLS for data in transit, strong algorithms for data at rest, avoid custom crypto, and never disable certificate verification.",
    ),
    "A03": OwaspCategory(
        "A03",
        "Injection",
        "Use parameterized queries, safe APIs, input validation, and avoid dynamic evaluation (eval/exec) or string-built commands.",
    ),
    "A04": OwaspCategory(
        "A04",
        "Insecure Design",
        "Add threat modeling and secure-by-design requirements; implement rate limits, secure defaults, and abuse-case tests.",
    ),
    "A05": OwaspCategory(
        "A05",
        "Security Misconfiguration",
        "Disable debug, set secure headers, harden configs, least privilege, and keep safe defaults across environments.",
    ),
    "A06": OwaspCategory(
        "A06",
        "Vulnerable and Outdated Components",
        "Pin and regularly update dependencies; track SBOMs; remove unused components; use trusted sources.",
    ),
    "A07": OwaspCategory(
        "A07",
        "Identification and Authentication Failures",
        "Use secure session management, MFA where appropriate, strong password policies, and avoid hardcoded credentials.",
    ),
    "A08": OwaspCategory(
        "A08",
        "Software and Data Integrity Failures",
        "Verify integrity of updates and dependencies, use signed artifacts, protect CI/CD, and avoid unsafe deserialization.",
    ),
    "A09": OwaspCategory(
        "A09",
        "Security Logging and Monitoring Failures",
        "Log security-relevant events with context, centralize monitoring, alert on anomalies, and protect logs from tampering.",
    ),
    "A10": OwaspCategory(
        "A10",
        "Server-Side Request Forgery (SSRF)",
        "Restrict outbound requests with allowlists, block internal IP ranges, validate URLs, and use dedicated egress controls.",
    ),
}


def get_category(owasp_id: str) -> OwaspCategory:
    return OWASP_TOP10_2021.get(
        owasp_id,
        OwaspCategory(owasp_id, "Unknown", "Review and remediate per secure coding best practices."),
    )
