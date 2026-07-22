from __future__ import annotations

import base64
import json
import re

from ..heuristics import is_client_file
from ..model import Finding, Project, Severity
from ._util import finding_at_line, finding_from_match

CHECK_ID = "SERVICE_ROLE"

SERVICE_ROLE_ENV = re.compile(
    r"(SUPABASE_)?SERVICE_ROLE(_KEY)?|serviceRole(Key)?", re.IGNORECASE
)

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")


def _decode_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        padded = payload + "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, json.JSONDecodeError):
        return None
    role = data.get("role")
    return role if isinstance(role, str) else None


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.files:
        client = is_client_file(sf)
        literal_found = False
        for match in JWT.finditer(sf.text):
            role = _decode_role(match.group(0))
            if role != "service_role":
                continue
            literal_found = True
            severity = Severity.CRITICAL if client else Severity.HIGH
            location = (
                "client bundle" if client else "server code committed to the repo"
            )
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title=f"Supabase service_role JWT in {location}",
                    severity=severity,
                    remediation="The service_role key bypasses RLS. Rotate it, remove it from source, and only use it in trusted server environments loaded from secrets.",
                )
            )

        if not client or literal_found:
            continue
        for line_no, line in enumerate(sf.lines, start=1):
            if SERVICE_ROLE_ENV.search(line):
                findings.append(
                    finding_at_line(
                        sf,
                        line_no,
                        check_id=CHECK_ID,
                        title="Service-role key referenced in client code",
                        severity=Severity.CRITICAL,
                        remediation="Never expose the service-role key to the browser. Use the anon key on the client and perform privileged work in a server route or edge function.",
                    )
                )
                break

    return findings
