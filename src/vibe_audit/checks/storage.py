from __future__ import annotations

import re

from ..model import Finding, Project, Severity
from ._util import finding_from_match

CHECK_ID = "STORAGE"

PUBLIC_BUCKET_SQL = re.compile(
    r"(?:insert\s+into\s+storage\.buckets|storage\.create_bucket)\b[\s\S]{0,240}?(?:public['\"]?\s*[:=,]?\s*)?\btrue\b",
    re.IGNORECASE,
)

PUBLIC_BUCKET_JS = re.compile(
    r"createBucket\s*\(\s*[^)]*public\s*:\s*true",
    re.IGNORECASE | re.DOTALL,
)

S3_PUBLIC_PRINCIPAL = re.compile(
    r'"Effect"\s*:\s*"Allow"[\s\S]{0,160}?"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})',
    re.IGNORECASE,
)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []

    for sf in project.by_suffix(".sql"):
        for match in PUBLIC_BUCKET_SQL.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="Storage bucket created as public",
                    severity=Severity.HIGH,
                    remediation="Set the bucket to private and serve files through signed URLs or an authenticated route unless the content is genuinely public.",
                )
            )

    for sf in project.by_suffix(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        for match in PUBLIC_BUCKET_JS.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="Storage bucket created as public",
                    severity=Severity.HIGH,
                    remediation="Create the bucket private and issue signed URLs for downloads instead of exposing every object.",
                )
            )

    for sf in project.by_suffix(".json", ".tf"):
        for match in S3_PUBLIC_PRINCIPAL.finditer(sf.text):
            findings.append(
                finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title="Bucket policy allows access from any principal",
                    severity=Severity.HIGH,
                    remediation="Scope the policy Principal to specific accounts or roles, and block public access at the account level.",
                )
            )

    return findings
