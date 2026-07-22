from __future__ import annotations

import re

from ..heuristics import is_api_route
from ..model import Finding, Project, Severity
from ._util import finding_at_line

CHECK_ID = "WEBHOOK"

WEBHOOK_HINT = re.compile(r"webhook", re.IGNORECASE)

VERIFICATION_TOKENS = (
    "constructevent",
    "webhooks.constructevent",
    "verifyheader",
    "verify_header",
    "verify_signature",
    "verifysignature",
    "stripe-signature",
    "x-hub-signature",
    "svix",
    "createhmac",
    "hmac.new",
    "hmac.compare",
    "compare_digest",
    "timingsafeequal",
    "webhook secret",
    "webhook_secret",
    "signing_secret",
    "signingsecret",
)

HANDLER_HINT = re.compile(
    r"\b(export\s+async\s+function|export\s+function|export\s+const|app\.(post|put)|router\.(post|put)|@app\.route|def\s+\w+\s*\()",
    re.IGNORECASE,
)


def _is_webhook_file(sf) -> bool:
    if WEBHOOK_HINT.search(sf.relpath):
        return True
    return bool(WEBHOOK_HINT.search(sf.text)) and is_api_route(sf)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for sf in project.by_suffix(
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb"
    ):
        if not _is_webhook_file(sf):
            continue
        low = sf.text.lower()
        if any(token in low for token in VERIFICATION_TOKENS):
            continue
        if not HANDLER_HINT.search(sf.text):
            continue
        match = WEBHOOK_HINT.search(sf.text) or WEBHOOK_HINT.search(sf.relpath)
        line = sf.line_of(match.start()) if match and WEBHOOK_HINT.search(sf.text) else 1
        findings.append(
            finding_at_line(
                sf,
                line,
                check_id=CHECK_ID,
                title="Webhook endpoint accepts requests without signature verification",
                severity=Severity.HIGH,
                remediation="Verify the provider signature (e.g. stripe.webhooks.constructEvent or an HMAC compare_digest) against the raw request body before trusting the payload.",
            )
        )
    return findings
