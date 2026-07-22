from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        return cls[name.strip().upper()]


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    severity: Severity
    file: str
    line: int
    excerpt: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.label,
            "file": self.file,
            "line": self.line,
            "excerpt": self.excerpt,
            "remediation": self.remediation,
        }


@dataclass
class SourceFile:
    path: Path
    root: Path
    text: str

    @property
    def relpath(self) -> str:
        return self.path.relative_to(self.root).as_posix()

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    def line_of(self, index: int) -> int:
        return self.text.count("\n", 0, index) + 1


@dataclass
class Project:
    root: Path
    files: list[SourceFile] = field(default_factory=list)

    def by_suffix(self, *suffixes: str) -> list[SourceFile]:
        wanted = {s.lower() for s in suffixes}
        return [f for f in self.files if f.path.suffix.lower() in wanted]
