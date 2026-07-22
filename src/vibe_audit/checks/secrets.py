from __future__ import annotations

import re

from ..heuristics import shannon_entropy
from ..model import Finding, Project, Severity
from ._util import finding_at_line, finding_from_match

CHECK_ID = "SECRET"

PLACEHOLDER_TOKENS = (
    "your",
    "example",
    "placeholder",
    "changeme",
    "xxxx",
    "<",
    "dummy",
    "sample",
    "test-key",
    "redacted",
    "insert",
    "todo",
    "0000000000",
)


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    return any(token in low for token in PLACEHOLDER_TOKENS)


PATTERNS: list[tuple[str, re.Pattern, Severity, str]] = [
    (
        "Stripe live secret key",
        re.compile(r"sk_live_[0-9A-Za-z]{16,}"),
        Severity.CRITICAL,
        "Rotate the key in the Stripe dashboard immediately and load it from a server-only environment variable.",
    ),
    (
        "Stripe restricted live key",
        re.compile(r"rk_live_[0-9A-Za-z]{16,}"),
        Severity.CRITICAL,
        "Rotate the restricted key and store it server-side only.",
    ),
    (
        "AWS access key id",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        Severity.CRITICAL,
        "Disable the key in IAM, rotate credentials, and use scoped roles instead of static keys.",
    ),
    (
        "GitHub personal access token",
        re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"),
        Severity.CRITICAL,
        "Revoke the token at github.com/settings/tokens and issue a fine-grained replacement.",
    ),
    (
        "OpenAI API key",
        re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
        Severity.CRITICAL,
        "Revoke the key in the OpenAI dashboard and proxy calls through a server so the key never reaches the client.",
    ),
    (
        "Anthropic API key",
        re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
        Severity.CRITICAL,
        "Revoke the key in the Anthropic console and keep it server-side only.",
    ),
    (
        "Google API key",
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        Severity.HIGH,
        "Restrict or rotate the key in Google Cloud console and apply application/API restrictions.",
    ),
    (
        "Slack token",
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
        Severity.HIGH,
        "Revoke the token in the Slack app admin and re-issue with least privilege.",
    ),
    (
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        "Remove the private key from the repository, rotate the key pair, and store secrets in a vault.",
    ),
    (
        "Stripe test secret key",
        re.compile(r"sk_test_[0-9A-Za-z]{16,}"),
        Severity.LOW,
        "Test keys are low risk but should still live in environment variables, not source control.",
    ),
]

ASSIGNMENT = re.compile(
    r"""(?P<name>[A-Za-z0-9_]*(?:secret|token|passwd|password|apikey|api_key|access[_-]?key|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]*)"""
    r"""\s*[:=]\s*['"](?P<value>[^'"\s]{16,})['"]""",
    re.IGNORECASE,
)

ENV_ASSIGNMENT = re.compile(
    r"""^(?P<name>[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_SECRET)[A-Z0-9_]*)"""
    r"""=(?P<value>[^\s'"#]{16,})\s*$""",
    re.MULTILINE,
)

ENV_SECRET_NAME = re.compile(
    r"""^(?P<name>[A-Z0-9_]*(?:SERVICE_ROLE|CLIENT_SECRET|SECRET|TOKEN|PASSWORD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*)"""
    r"""\s*=\s*(?P<value>[^\r\n]*)""",
    re.IGNORECASE | re.MULTILINE,
)

ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")


def _matched_by_pattern(value: str) -> bool:
    return any(pattern.search(value) for _, pattern, _, _ in PATTERNS)


def _is_committed_env_file(sf) -> bool:
    name = sf.path.name
    if name != ".env" and not name.startswith(".env."):
        return False
    return not name.endswith(ENV_EXAMPLE_SUFFIXES)


def run(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for sf in project.files:
        for title, pattern, severity, remediation in PATTERNS:
            for match in pattern.finditer(sf.text):
                if _looks_like_placeholder(match.group(0)):
                    continue
                f = finding_from_match(
                    sf,
                    match,
                    check_id=CHECK_ID,
                    title=title,
                    severity=severity,
                    remediation=remediation,
                )
                key = (f.file, f.line, title)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(f)

        for match in list(ASSIGNMENT.finditer(sf.text)) + list(
            ENV_ASSIGNMENT.finditer(sf.text)
        ):
            value = match.group("value")
            if _looks_like_placeholder(value) or _matched_by_pattern(value):
                continue
            if value.startswith(("http://", "https://", "process.env", "import.meta")):
                continue
            if "${" in value or value.endswith("_KEY") or value.endswith("_SECRET"):
                continue
            if shannon_entropy(value) < 3.5:
                continue
            f = finding_from_match(
                sf,
                match,
                check_id=CHECK_ID,
                title="High-entropy secret assigned in source",
                severity=Severity.HIGH,
                remediation="Move the value into an untracked environment variable and rotate it if it was ever committed.",
            )
            key = (f.file, f.line, f.title)
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)

    flagged_lines = {(f.file, f.line) for f in findings}
    for sf in project.files:
        if not _is_committed_env_file(sf):
            continue
        for match in ENV_SECRET_NAME.finditer(sf.text):
            value = match.group("value").strip().strip("'\"")
            if len(value) < 6:
                continue
            if value.startswith(("${", "process.env", "import.meta", "http://", "https://")):
                continue
            line = sf.line_of(match.start())
            if (sf.relpath, line) in flagged_lines:
                continue
            f = finding_at_line(
                sf,
                line,
                check_id=CHECK_ID,
                title="Secret committed in a tracked .env file",
                severity=Severity.HIGH,
                remediation="Commit only a .env.example with placeholders, keep the real .env untracked (add it to .gitignore), and rotate any secret that was ever committed.",
            )
            key = (f.file, f.line, f.title)
            if key in seen:
                continue
            seen.add(key)
            flagged_lines.add((f.file, f.line))
            findings.append(f)

    return findings
