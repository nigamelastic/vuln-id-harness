"""Workspace learnings memory: record outcomes and feed them back into future briefs."""

from __future__ import annotations

from pathlib import Path

from . import config
from .errors import VidhError
from .journal import append_journal
from .ledger import add_event, connect
from .textutil import is_placeholder, now_iso, one_line

KINDS = ("confirmed", "false-positive", "duplicate", "near-miss", "note")


def _global_path(root: Path) -> Path:
    return root / "LEARNINGS.md"


def _target_path(paths: config.TargetPaths) -> Path:
    return paths.base / "LEARNINGS.md"


def _ensure_header(path: Path, title: str) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# {title}\n\n", encoding="utf-8")


def add_learning(
    root: str | Path,
    *,
    target: str | None = None,
    kind: str,
    title: str,
    lesson: str,
    refs: str = "",
) -> dict:
    root = config.require_initialized(root)
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise VidhError(f"kind must be one of: {', '.join(KINDS)}")
    if is_placeholder(title):
        raise VidhError("title is required")
    if is_placeholder(lesson):
        raise VidhError("lesson is required")
    title = one_line(title)
    lesson = one_line(lesson)
    refs = one_line(refs)
    ts = now_iso()
    repo = "-"
    target_path = None
    if target:
        paths = config.resolve_target(root, target)
        repo = paths.repo
        target_path = _target_path(paths)
        _ensure_header(target_path, f"Learnings — {paths.repo}")
        line = f"- {ts} | {kind} | {title} | {lesson}" + (f" | refs: {refs}" if refs else "") + "\n"
        with target_path.open("a", encoding="utf-8") as fh:
            fh.write(line)
    gpath = _global_path(root)
    _ensure_header(gpath, "Learnings (workspace memory)")
    scope = repo if repo != "-" else "global"
    gline = f"- {ts} | {scope} | {kind} | {title} | {lesson}" + (f" | refs: {refs}" if refs else "") + "\n"
    with gpath.open("a", encoding="utf-8") as fh:
        fh.write(gline)
    with connect(root / "ledger.sqlite") as conn:
        add_event(
            conn,
            actor="operator",
            action="memory.learn",
            repo=repo,
            ref=kind,
            detail={"title": title, "lesson": lesson, "refs": refs, "ts": ts},
        )
    if target_path is not None:
        append_journal(
            config.resolve_target(root, target).journal,
            actor="operator",
            action="memory.learn",
            target=repo,
            ref=kind,
            detail=f"{title} — {lesson}",
        )
    return {
        "ts": ts,
        "scope": scope,
        "kind": kind,
        "title": title,
        "lesson": lesson,
        "refs": refs,
        "global_path": str(gpath),
        "target_path": str(target_path) if target_path else None,
    }


def list_learnings(root: str | Path, *, target: str | None = None, limit: int = 20) -> list[dict]:
    root = config.require_initialized(root)
    if target:
        paths = config.resolve_target(root, target)
        path = _target_path(paths)
    else:
        path = _global_path(root)
    if not path.exists():
        return []
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("- "):
            continue
        parts = [p.strip() for p in line[2:].split(" | ")]
        if len(parts) >= 5 and target is None:
            rows.append(
                {
                    "ts": parts[0],
                    "scope": parts[1],
                    "kind": parts[2],
                    "title": parts[3],
                    "lesson": " | ".join(parts[4:]),
                }
            )
        elif len(parts) >= 4:
            rows.append({"ts": parts[0], "kind": parts[1], "title": parts[2], "lesson": " | ".join(parts[3:])})
        else:
            rows.append({"raw": line[2:]})
    return rows[-max(1, limit) :]


def recent_lessons_for_brief(root: str | Path, *, target: str | None = None, limit: int = 8) -> list[str]:
    """Return short trusted internal lessons for inclusion in agent briefs."""
    root = config.require_initialized(root)
    items: list[str] = []
    # target-specific first, then global
    sources: list[Path] = []
    if target:
        try:
            paths = config.resolve_target(root, target)
            sources.append(_target_path(paths))
        except Exception:
            pass
    sources.append(_global_path(root))
    seen: set[str] = set()
    for path in sources:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.startswith("- "):
                continue
            msg = line[2:].strip()
            if msg in seen:
                continue
            seen.add(msg)
            items.append(msg)
    return items[-max(1, limit) :]
