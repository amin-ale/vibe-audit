from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .model import Finding, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {sev.label: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.label] += 1
    return counts


def render_terminal(
    findings: list[Finding],
    *,
    target: str,
    scanned: int,
    fail_on: Severity,
    console: Console | None = None,
) -> None:
    console = console or Console()
    console.print()
    console.print(
        Panel(
            Text(f"vibe-audit  ·  {target}", style="bold"),
            subtitle=f"{scanned} files scanned",
            expand=False,
        )
    )

    if not findings:
        console.print("[bold green]No misconfigurations found.[/bold green]\n")
        return

    for sev in SEVERITY_ORDER:
        bucket = [f for f in findings if f.severity == sev]
        if not bucket:
            continue
        table = Table(
            title=f"{sev.label}  ({len(bucket)})",
            title_style=SEVERITY_STYLE[sev],
            title_justify="left",
            show_lines=False,
            expand=True,
            header_style="bold",
        )
        table.add_column("Check", style="magenta", no_wrap=True)
        table.add_column("Location", style="cyan", no_wrap=True)
        table.add_column("Finding")
        for f in bucket:
            table.add_row(
                f.check_id,
                f"{f.file}:{f.line}",
                Text(f.title, style="white")
                + Text(f"\n{f.remediation}", style="dim"),
            )
        console.print(table)
        console.print()

    counts = summarize(findings)
    summary = "  ".join(
        f"[{SEVERITY_STYLE[sev]}] {counts[sev.label]} {sev.label} [/]"
        for sev in SEVERITY_ORDER
        if counts[sev.label]
    )
    console.print(summary)
    blocking = sum(1 for f in findings if f.severity >= fail_on)
    if blocking:
        console.print(
            f"\n[bold red]{blocking} finding(s) at or above {fail_on.label}: failing.[/bold red]\n"
        )
    else:
        console.print(
            f"\n[bold green]No findings at or above {fail_on.label}.[/bold green]\n"
        )


def build_json(
    findings: list[Finding],
    *,
    target: str,
    scanned: int,
    fail_on: Severity,
) -> str:
    payload = {
        "tool": "vibe-audit",
        "target": target,
        "files_scanned": scanned,
        "fail_on": fail_on.label,
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)
