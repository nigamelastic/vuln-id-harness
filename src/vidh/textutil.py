"""Small shared text helpers."""

from __future__ import annotations

import re
from datetime import UTC, datetime

PLACEHOLDER_EXACT = {
    "",
    "-",
    "...",
    "…",
    "n/a",
    "na",
    "none",
    "null",
    "nil",
    "tbd",
    "todo",
    "pending",
    "unknown",
    "unset",
    "not set",
    "not yet recorded",
    "replace me",
    "placeholder",
}

_PLACEHOLDER_ANGLE_RE = re.compile(r"^<[^<>\n]+>$")
_PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:<[^<>\n]+>|todo\b|tbd\b|fill (?:me )?in\b|replace (?:me|this)\b|pending\b)", re.IGNORECASE
)


def is_placeholder(text: str | None) -> bool:
    """True when *text* is empty or an obvious template placeholder."""
    if text is None:
        return True
    t = text.strip()
    if t.lower() in PLACEHOLDER_EXACT:
        return True
    if _PLACEHOLDER_ANGLE_RE.match(t):
        return True
    if _PLACEHOLDER_PREFIX_RE.match(t) and len(t) <= 160:
        # e.g. "<short title>", "TODO: ...", "pending review" is NOT flagged unless it is clearly a stub
        first_line = t.splitlines()[0].strip()
        if first_line.lower() in PLACEHOLDER_EXACT or first_line.startswith("<"):
            return True
        if re.match(r"^(todo|tbd)\b", first_line, re.IGNORECASE):
            return True
    return False


def one_line(text: str) -> str:
    """Collapse all whitespace to single spaces."""
    return " ".join(text.split())


def slugify_repo(repo: str) -> str:
    """Slug used for workspace dirs and FIND ids: repo name, lowercase."""
    name = repo.rstrip("/").split("/")[-1]
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "target"


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def norm_key(key: str) -> str:
    """Normalize a section key for lookups (lowercase, collapse non-alnum to spaces)."""
    return re.sub(r"[^a-z0-9]+", " ", key.lower()).strip()
