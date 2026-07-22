from __future__ import annotations

import re

from ..model import Finding, Project, Severity
from ._util import finding_from_match

CHECK_ID = "CORS"

WILDCARD_HEADER = re.compile(
    r"""access-control-allow-origin['"]?\s*[:,]\s*['"]\*['"]""",
    re.IGNORECASE,
)

CORS_ORIGIN_WILDCARD = re.compile(
    r"origin\s*:\s*(?:['\"]\*['\"]|true)",
    re.IGNORECASE,
)

BARE_CORS = re.compile(r"\bcors\s*\(\s*\)")

CREDENTIALS = re.compile(
    r"access-control-allow-credentials['\"]?\s*[:,]\s*['\"]?true|credentials\s*:\s*true",
    re.IGNORECASE,
)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.by_suffix(
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".json"
    ):
        has_credentials = bool(CREDENTIALS.search(sf.text))
        for match in WILDCARD_HEADER.finditer(sf.text):
            severity = Severity.HIGH if has_credentials else Severity.MEDIUM
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="CORS allows any origin (*)"
                    + (" with credentials" if has_credentials else ""),
                    severity=severity,
                    remediation="Return an explicit allow-list of trusted origins. A wildcard combined with credentials is rejected by browsers and signals an overly open policy.",
                )
            )
        for match in CORS_ORIGIN_WILDCARD.finditer(sf.text):
            severity = Severity.HIGH if has_credentials else Severity.MEDIUM
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="CORS middleware configured with wildcard origin",
                    severity=severity,
                    remediation="Replace the wildcard/true origin with a function or list that validates the request origin against known frontends.",
                )
            )
        for match in BARE_CORS.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="cors() enabled with default (wildcard) configuration",
                    severity=Severity.MEDIUM,
                    remediation="Pass an explicit origin option to cors(); the default reflects any origin.",
                )
            )
    return findings
