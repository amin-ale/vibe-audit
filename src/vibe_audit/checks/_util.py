from __future__ import annotations

import re

from ..model import Finding, Severity, SourceFile


def excerpt_at(sf: SourceFile, line_number: int) -> str:
    lines = sf.lines
    if 1 <= line_number <= len(lines):
        return lines[line_number - 1].strip()[:200]
    return ""


def finding_from_match(
    sf: SourceFile,
    match: re.Match,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    remediation: str,
) -> Finding:
    line = sf.line_of(match.start())
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        file=sf.relpath,
        line=line,
        excerpt=excerpt_at(sf, line),
        remediation=remediation,
    )


def finding_at_line(
    sf: SourceFile,
    line: int,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    remediation: str,
) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        file=sf.relpath,
        line=line,
        excerpt=excerpt_at(sf, line),
        remediation=remediation,
    )
