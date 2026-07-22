from pathlib import Path

from vibe_audit.heuristics import (
    is_api_route,
    is_client_file,
    shannon_entropy,
)
from vibe_audit.model import SourceFile


def make(relpath: str, text: str = "") -> SourceFile:
    root = Path("/project")
    return SourceFile(path=root / relpath, root=root, text=text)


def test_entropy_orders_random_above_words():
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("password")
    assert shannon_entropy("password") < shannon_entropy("9f2b7c41ae6d48f0")


def test_client_file_detection():
    assert is_client_file(make("src/components/Login.tsx"))
    assert is_client_file(make("src/App.jsx"))
    assert not is_client_file(make("app/api/login/route.ts"))


def test_use_client_directive_marks_client():
    assert is_client_file(make("src/lib/data.ts", '"use client";\nexport const x = 1;'))


def test_api_route_detection():
    assert is_api_route(make("app/api/login/route.ts"))
    assert is_api_route(make("pages/api/hook.ts"))
    assert not is_api_route(make("src/components/Button.tsx"))
