"""`vidh doctor` — environment and workspace health checks (read-only)."""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
from pathlib import Path

from . import cards as cards_mod
from . import config
from .safety import scan_tree
from .textutil import is_placeholder


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def run_doctor(root: str | Path | None = None, *, package_root: Path | None = None) -> dict:
    """Run health checks against the current environment and workspace (no network, no mutations)."""
    checks: list[dict[str, str]] = []
    py_ok = sys.version_info >= (3, 11)
    checks.append(_check("python", "ok" if py_ok else "fail", f"Python {sys.version.split()[0]} (need >= 3.11)"))
    git_path = shutil.which("git")
    checks.append(
        _check("git", "ok" if git_path else "warn", git_path or "git not found (online acquisition needs it)")
    )
    gh_path = shutil.which("gh")
    checks.append(
        _check(
            "gh-cli",
            "ok" if gh_path else "warn",
            gh_path or "gh not found (advisory fetch / dup-check online / ledger sync offline only)",
        )
    )
    checks.append(
        _check(
            "agent-backend",
            "ok" if os.environ.get("VIDH_AGENT_CMD") else "warn",
            "VIDH_AGENT_CMD is set"
            if os.environ.get("VIDH_AGENT_CMD")
            else "VIDH_AGENT_CMD not set (optional; pass --backend-cmd to `vidh agent run`)",
        )
    )

    pkg = package_root or Path(__file__).resolve().parent
    violations = scan_tree(pkg)
    checks.append(
        _check(
            "safety-grep-gate",
            "ok" if not violations else "fail",
            "no forbidden submission/network-write patterns in package source"
            if not violations
            else f"{len(violations)} forbidden pattern(s) in package source",
        )
    )

    resolved = Path(root).expanduser().resolve() if root is not None else Path.cwd().resolve()
    initialized = config.is_initialized(resolved)
    checks.append(
        _check(
            "workspace",
            "ok" if initialized else "fail",
            f"initialized at {resolved}" if initialized else f"not initialized at {resolved} (run `vidh init`)",
        )
    )

    if initialized:
        cfg_path = resolved / config.CONFIG_FILENAME
        writable = os.access(resolved, os.W_OK)
        checks.append(
            _check(
                "workspace-writable",
                "ok" if writable else "fail",
                f"{cfg_path.name} present; workspace writable={writable}",
            )
        )
        ledger = resolved / "ledger.sqlite"
        try:
            conn = sqlite3.connect(f"file:{ledger}?mode=ro", uri=True)
            try:
                quick = conn.execute("PRAGMA quick_check").fetchone()[0]
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            finally:
                conn.close()
            required = {
                "targets",
                "audits",
                "findings",
                "gate_verdicts",
                "card_outcomes",
                "chains",
                "events",
                "audit_queue",
                "agent_runs",
            }
            missing = sorted(required - tables)
            ledger_ok = quick == "ok" and not missing
            detail = f"quick_check={quick}; tables={len(tables)}" + (
                f"; missing={','.join(missing)}" if missing else ""
            )
            checks.append(_check("ledger", "ok" if ledger_ok else "fail", detail))
        except sqlite3.Error as exc:
            checks.append(_check("ledger", "fail", f"cannot read ledger.sqlite: {exc}"))

        cards_dir = resolved / "patterns" / "cards"
        try:
            cards = cards_mod.load_cards(cards_dir)
            checks.append(_check("pattern-library", "ok", f"{len(cards)} cards valid in {cards_dir}"))
        except Exception as exc:
            checks.append(_check("pattern-library", "fail", f"{exc}"))

        intake_files = sorted((resolved / "workspaces").glob("*/intake.yaml"))
        checks.append(
            _check(
                "targets",
                "ok",
                f"{len(intake_files)} target(s) in workspaces/"
                + ("" if not intake_files else f" ({', '.join(p.parent.name for p in intake_files)})"),
            )
        )
        # Surface any finding files that fail to parse or have placeholder-only state.
        broken: list[str] = []
        for fpath in sorted((resolved / "workspaces").glob("*/findings/FIND-*.md")):
            try:
                from .findings import load_finding

                doc = load_finding(fpath)
                if is_placeholder(doc.meta.id):
                    broken.append(fpath.name)
            except Exception:
                broken.append(fpath.name)
        checks.append(
            _check(
                "findings",
                "ok" if not broken else "fail",
                "all finding files parse" if not broken else f"unparseable findings: {', '.join(broken)}",
            )
        )

    ok = all(c["status"] != "fail" for c in checks)
    return {"ok": ok, "root": str(resolved), "checks": checks}
