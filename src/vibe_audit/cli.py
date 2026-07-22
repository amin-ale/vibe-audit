from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console

from . import __version__
from .checks import run_all
from .loader import load_project
from .model import Severity
from .report import build_json, render_terminal

DISCLAIMER = (
    "vibe-audit performs static analysis only. Run it only against projects you own "
    "or have written authorization to test. Findings are point-in-time and are not a "
    "guarantee of security."
)

FAIL_ON_CHOICES = ["critical", "high", "medium", "low", "info"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibe-audit",
        description="Scan an AI-generated (Lovable/Bolt/Supabase-style) project for common misconfigurations.",
        epilog=DISCLAIMER,
    )
    parser.add_argument("--version", action="version", version=f"vibe-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a project directory")
    scan.add_argument("path", type=Path, help="Path to the project directory to scan")
    scan.add_argument(
        "--json",
        action="store_true",
        help="Emit findings as JSON on stdout (for CI)",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="Exit non-zero when any finding is at or above this severity (default: high)",
    )
    scan.add_argument(
        "--no-disclaimer",
        action="store_true",
        help="Suppress the authorization disclaimer in terminal output",
    )
    return parser


def run_scan(args: argparse.Namespace) -> int:
    target: Path = args.path
    stderr = Console(stderr=True)

    if not target.exists() or not target.is_dir():
        stderr.print(f"[bold red]error:[/bold red] not a directory: {target}")
        return 2

    project = load_project(target)
    findings = run_all(project)
    fail_on = Severity.from_name(args.fail_on)
    target_label = target.as_posix()

    if args.json:
        sys.stdout.write(
            build_json(
                findings,
                target=target_label,
                scanned=len(project.files),
                fail_on=fail_on,
            )
            + "\n"
        )
    else:
        render_terminal(
            findings,
            target=target_label,
            scanned=len(project.files),
            fail_on=fail_on,
        )
        if not args.no_disclaimer:
            Console().print(f"[dim]{DISCLAIMER}[/dim]\n")

    blocking = any(f.severity >= fail_on for f in findings)
    return 1 if blocking else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
