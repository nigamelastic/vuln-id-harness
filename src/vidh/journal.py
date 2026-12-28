"""Append-only audit journal (markdown on disk)."""

from __future__ import annotations

from pathlib import Path

from .textutil import now_iso, one_line


def append_journal(
    path: Path,
    *,
    actor: str,
    action: str,
    target: str = "-",
    ref: str = "-",
    detail: str = "",
) -> str:
    """Append one journal line; returns the line. Never rewrites existing content."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (
        f"- {now_iso()} | {one_line(actor) or '-'} | {one_line(action) or '-'} | "
        f"{one_line(target) or '-'} | {one_line(ref) or '-'} | {one_line(detail) or '-'}"
    )
    with path.open("a", encoding="utf-8") as fh:
        if fh.tell() == 0:
            fh.write("# Audit journal (append-only)\n\n")
        fh.write(line + "\n")
    return line


def read_journal(path: Path) -> list[str]:
    if not Path(path).exists():
        return []
    return [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.startswith("- ")]
