from __future__ import annotations

import re

from ..heuristics import is_api_route
from ..model import Finding, Project, Severity
from ._util import finding_at_line

CHECK_ID = "RATE_LIMIT"

RATE_LIMIT_TOKENS = (
    "ratelimit",
    "rate-limit",
    "rate_limit",
    "express-rate-limit",
    "@upstash/ratelimit",
    "slowdown",
    "slow-down",
    "throttle",
    "leakybucket",
    "leaky-bucket",
    "tokenbucket",
    "bottleneck",
    "limiter",
)

HANDLER = re.compile(
    r"\b(export\s+async\s+function\s+(GET|POST|PUT|PATCH|DELETE)|export\s+default|app\.(get|post|put|patch|delete)|router\.(get|post|put|patch|delete)|@app\.route|serve\s*\()",
    re.IGNORECASE,
)

MUTATING = re.compile(
    r"\b(POST|PUT|PATCH|DELETE)\b|\.(post|put|patch|delete)\s*\(|insert\(|update\(|delete\(|signin|signup|login|register|reset",
    re.IGNORECASE,
)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.by_suffix(
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go"
    ):
        if not is_api_route(sf):
            continue
        low = sf.text.lower()
        if any(token in low for token in RATE_LIMIT_TOKENS):
            continue
        if not HANDLER.search(sf.text):
            continue
        if not MUTATING.search(sf.text):
            continue
        match = HANDLER.search(sf.text)
        line = sf.line_of(match.start())
        findings.append(
            finding_at_line(
                sf,
                line,
                check_id=CHECK_ID,
                title="API route has no rate limiting",
                severity=Severity.MEDIUM,
                remediation="Add a rate limiter (e.g. @upstash/ratelimit or express-rate-limit) keyed by IP or user so the endpoint cannot be brute-forced or abused.",
            )
        )
    return findings
