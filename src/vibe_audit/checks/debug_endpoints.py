from __future__ import annotations

import re

from ..model import Finding, Project, Severity
from ._util import finding_from_match

CHECK_ID = "DEBUG"

DEBUG_ROUTE = re.compile(
    r"""(?:app|router)\.(?:get|post|use|all)\s*\(\s*['"](?P<path>/(?:__)?(?:debug|dev|test|admin/debug|phpinfo)[^'"]*)['"]""",
    re.IGNORECASE,
)

FLASK_DEBUG = re.compile(
    r"""(?:app\.run\([^)]*debug\s*=\s*True|debug\s*=\s*True[^)]*\)|FLASK_DEBUG\s*=\s*1|app\.debug\s*=\s*True)""",
    re.IGNORECASE,
)

EXPRESS_DEBUG = re.compile(
    r"""(?:errorhandler\s*\(\s*\)|app\.set\s*\(\s*['"]env['"]\s*,\s*['"]development['"]\s*\))""",
    re.IGNORECASE,
)

ENV_DEBUG = re.compile(
    r"""^(?:DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*=\s*(?:1|true|on)\s*$""",
    re.IGNORECASE | re.MULTILINE,
)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.by_suffix(
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb"
    ):
        for match in DEBUG_ROUTE.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title=f"Debug/dev route '{match.group('path')}' is registered",
                    severity=Severity.MEDIUM,
                    remediation="Remove the endpoint or guard it behind an authenticated admin check and a production environment flag.",
                )
            )
        for match in FLASK_DEBUG.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="Debug mode enabled in application code",
                    severity=Severity.HIGH,
                    remediation="Debug mode exposes an interactive stack trace console. Drive it from an environment variable that defaults to off in production.",
                )
            )
        for match in EXPRESS_DEBUG.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="Development error handling wired into the app",
                    severity=Severity.MEDIUM,
                    remediation="Verbose error handlers leak stack traces. Gate them on NODE_ENV !== 'production'.",
                )
            )

    for sf in project.files:
        if sf.path.name == ".env" or sf.path.name.startswith(".env."):
            if sf.path.name.endswith(".example") or sf.path.name.endswith(".sample"):
                continue
            for match in ENV_DEBUG.finditer(sf.text):
                findings.append(
                    finding_from_match(
                        sf,
                        match,
                        check_id=CHECK_ID,
                        title="Debug flag enabled in committed env file",
                        severity=Severity.MEDIUM,
                        remediation="Ship .env files out of source control and keep DEBUG off in any environment that is publicly reachable.",
                    )
                )
    return findings
