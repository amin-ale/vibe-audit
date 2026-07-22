from __future__ import annotations

import math
import re

from .model import SourceFile

CLIENT_DIR_HINTS = (
    "src/components/",
    "src/pages/",
    "src/app/",
    "src/views/",
    "src/routes/",
    "src/lib/",
    "src/hooks/",
    "src/context/",
    "components/",
    "public/",
)

SERVER_PATH_HINTS = (
    "/api/",
    "api/",
    "server/",
    "supabase/functions/",
    "functions/",
    "netlify/functions/",
    "app/actions",
    ".server.",
)

FRONTEND_SUFFIXES = {".jsx", ".tsx", ".vue", ".svelte", ".astro"}


def _has_use_client(text: str) -> bool:
    head = text.lstrip()[:64]
    return head.startswith(("'use client'", '"use client"'))


def is_server_file(sf: SourceFile) -> bool:
    rel = sf.relpath.lower()
    return any(hint in rel for hint in SERVER_PATH_HINTS)


def is_client_file(sf: SourceFile) -> bool:
    if is_server_file(sf):
        return False
    rel = sf.relpath.lower()
    if _has_use_client(sf.text):
        return True
    if sf.path.suffix.lower() in FRONTEND_SUFFIXES:
        return True
    if any(hint in rel for hint in CLIENT_DIR_HINTS):
        return True
    if "import.meta.env" in sf.text or "next_public_" in sf.text.lower():
        return True
    return False


def is_api_route(sf: SourceFile) -> bool:
    rel = sf.relpath.lower()
    if "/api/" in rel or rel.startswith("api/"):
        return True
    if re.search(r"(^|/)route\.(ts|js|mjs)$", rel):
        return True
    if "supabase/functions/" in rel and sf.path.name in {"index.ts", "index.js"}:
        return True
    if "netlify/functions/" in rel or "server/" in rel:
        return True
    return False


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def strip_comment_lines(lines: list[str], markers: tuple[str, ...] = ("--", "//", "#")) -> list[str]:
    out = []
    for line in lines:
        stripped = line.strip()
        if any(stripped.startswith(marker) for marker in markers):
            out.append("")
        else:
            out.append(line)
    return out
