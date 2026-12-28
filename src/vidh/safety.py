"""Safety grep-gate: the codebase must contain no outbound submission code path.

Enforced in CI and by `vidh safety check`. This is a static backstop for the hard rule
that the harness prepares filings locally and a human submits them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Lines containing this marker are intentionally exempt (use sparingly, document why).
ALLOW_MARKER = "# vidh-safety-allow"

# Patterns are assembled from fragments so this module never matches its own source.
FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("smtp-client", re.compile(r"\b" + "smtp" + r"lib\b")),
    ("mail-transfer-binary", re.compile(r"\b" + "send" + r"mail\b")),
    ("smtp-send", re.compile(r"\b(?:SMTP|SMTP_SSL)\s*\(|\bSMTPServer\b")),
    ("http-client-post", re.compile(r"\b(?:requests|httpx|session|client|axios)\s*\.\s*post\s*\(")),
    (
        "gh-cli-post",
        re.compile(r"(?:-X[\"']?\s*[,\s]\s*[\"']?POST\b|--method(?:=|\s+)[\"']?POST\b)"),
    ),
    (
        "issue-pr-create",
        re.compile(
            r"\b(?:"
            + "create"
            + r"Issue|"
            + "create"
            + r"PullRequest|"
            + "create"
            + r"_issue|"
            + "create"
            + r"_pull|"
            + "open"
            + r"_pr)\b"
        ),
    ),
    ("email-send", re.compile(r"\b(?:" + "send" + r"_email|" + "send" + r"_message)\s*\(")),
    ("hackerone-api", re.compile(r"api\." + "hacker" + r"one\.com")),
    ("advisory-submit-url", re.compile("security/" + "advisories/" + "new")),
]


@dataclass(frozen=True)
class Violation:
    path: str
    line_no: int
    pattern: str
    line: str

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.path}:{self.line_no}: [{self.pattern}] {self.line.strip()}"


def scan_text(text: str, *, path: str = "<text>") -> list[Violation]:
    violations: list[Violation] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARKER in line:
            continue
        for name, pattern in FORBIDDEN_PATTERNS:
            if pattern.search(line):
                violations.append(Violation(path=path, line_no=line_no, pattern=name, line=line))
    return violations


def iter_python_files(root: Path) -> list[Path]:
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix == ".py" else []
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)


def scan_tree(root: Path) -> list[Violation]:
    violations: list[Violation] = []
    root = Path(root)
    for path in iter_python_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(root)) if root.is_dir() else str(path)
        violations.extend(scan_text(text, path=rel))
    return violations


def assert_clean(root: Path) -> None:
    from .errors import SafetyGateError

    violations = scan_tree(root)
    if violations:
        details = "\n".join(str(v) for v in violations)
        raise SafetyGateError(f"safety grep-gate found {len(violations)} forbidden pattern(s):\n{details}")
