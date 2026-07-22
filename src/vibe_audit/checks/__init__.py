from __future__ import annotations

from collections.abc import Callable

from ..model import Finding, Project
from . import (
    cors,
    debug_endpoints,
    rate_limit,
    rls,
    secrets,
    service_role,
    storage,
    webhooks,
)

Check = Callable[[Project], list[Finding]]

REGISTRY: list[Check] = [
    secrets.run,
    service_role.run,
    rls.run,
    storage.run,
    webhooks.run,
    cors.run,
    rate_limit.run,
    debug_endpoints.run,
]


def run_all(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for check in REGISTRY:
        findings.extend(check(project))
    findings.sort(key=lambda f: (-f.severity, f.file, f.line))
    return findings
