from __future__ import annotations

import re

from ..heuristics import strip_comment_lines
from ..model import Finding, Project, Severity, SourceFile
from ._util import finding_at_line

CHECK_ID = "RLS"

CREATE_TABLE = re.compile(
    r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?P<name>(?:\"?[A-Za-z0-9_]+\"?\.)?\"?[A-Za-z0-9_]+\"?)",
    re.IGNORECASE,
)

ENABLE_RLS = re.compile(
    r"alter\s+table\s+(?:\"?[A-Za-z0-9_]+\"?\.)?(?P<name>\"?[A-Za-z0-9_]+\"?)\s+enable\s+row\s+level\s+security",
    re.IGNORECASE,
)

PERMISSIVE_POLICY = re.compile(
    r"(using|with\s+check)\s*\(\s*true\s*\)", re.IGNORECASE
)


def _normalize(name: str) -> str:
    name = name.replace('"', "")
    return name.split(".")[-1].lower()


def _sql_text(sf: SourceFile) -> str:
    return "\n".join(strip_comment_lines(sf.lines, markers=("--",)))


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    sql_files = project.by_suffix(".sql")

    enabled: set[str] = set()
    for sf in sql_files:
        text = _sql_text(sf)
        for match in ENABLE_RLS.finditer(text):
            enabled.add(_normalize(match.group("name")))

    for sf in sql_files:
        text = _sql_text(sf)
        for match in CREATE_TABLE.finditer(text):
            table = _normalize(match.group("name"))
            if table in enabled:
                continue
            line = sf.line_of(match.start())
            findings.append(
                finding_at_line(
                    sf,
                    line,
                    check_id=CHECK_ID,
                    title=f"Table '{table}' has no row level security enabled",
                    severity=Severity.HIGH,
                    remediation=f"Run `alter table {table} enable row level security;` and add explicit policies, otherwise the anon key can read and write every row.",
                )
            )

        for match in PERMISSIVE_POLICY.finditer(text):
            line = sf.line_of(match.start())
            findings.append(
                finding_at_line(
                    sf,
                    line,
                    check_id=CHECK_ID,
                    title="Permissive RLS policy grants access to everyone",
                    severity=Severity.HIGH,
                    remediation="Replace `using (true)` with a predicate that checks auth.uid() or a role claim so rows are scoped to their owner.",
                )
            )

    return findings
