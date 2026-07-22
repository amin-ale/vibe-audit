from __future__ import annotations

from pathlib import Path

from .model import Project, SourceFile

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".cache",
    "coverage",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    "vendor",
}

SCANNED_SUFFIXES = {
    ".sql",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".py",
    ".go",
    ".rb",
    ".env",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
    ".html",
    ".vue",
    ".svelte",
    ".astro",
}

MAX_FILE_BYTES = 1_000_000


def _is_env_file(path: Path) -> bool:
    return path.name == ".env" or path.name.startswith(".env.")


def _should_scan(path: Path) -> bool:
    if _is_env_file(path):
        return True
    return path.suffix.lower() in SCANNED_SUFFIXES


def load_project(root: Path) -> Project:
    root = root.resolve()
    files: list[SourceFile] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if not _should_scan(path):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        files.append(SourceFile(path=path, root=root, text=text))
    return Project(root=root, files=files)
