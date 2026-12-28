"""Read-only ledger sync: reconcile external advisory state for filed findings (never submits)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from . import config
from .errors import VidhError
from .findings import load_finding, save_finding
from .ledger import connect, current_audit, record_audit_event, upsert_finding

GHSA_RE = re.compile(r"/security/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)

Fetcher = Callable[[str, str], dict]


def parse_ghsa_id(advisory_url: str | None) -> str | None:
    if not advisory_url:
        return None
    m = GHSA_RE.search(advisory_url)
    return m.group(1) if m else None


def gh_fetcher(repo: str, ghsa: str) -> dict:
    """Read-only GET of one advisory via `gh api` (no submission capability)."""
    if shutil.which("gh") is None:
        raise VidhError("gh CLI not found")
    proc = subprocess.run(  # noqa: S603 - fixed read-only GET argv
        ["gh", "api", "--method", "GET", f"repos/{repo}/security-advisories/{ghsa}"],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    if proc.returncode != 0:
        raise VidhError((proc.stderr or proc.stdout).strip()[:300])
    data = json.loads(proc.stdout or "{}")
    if not isinstance(data, dict):
        raise VidhError("unexpected advisory response shape")
    return data


def _format_external(data: dict) -> str:
    parts: list[str] = []
    state = data.get("state") or data.get("status")
    if state:
        parts.append(str(state))
    if data.get("cve_id"):
        parts.append(f"cve={data['cve_id']}")
    if data.get("severity"):
        parts.append(f"severity={data['severity']}")
    return " ".join(parts)


def sync_ledger(
    root: str | Path,
    *,
    online: bool = False,
    gh_fetcher_fn: Fetcher | None = None,
) -> list[dict]:
    """For every finding with an `advisory_url`, report/refresh external advisory state (read-only)."""
    root = config.require_initialized(root)
    fetcher = gh_fetcher_fn or gh_fetcher
    summary: list[dict] = []
    workspaces = root / "workspaces"
    if not workspaces.is_dir():
        return summary
    for tdir in sorted(workspaces.iterdir()):
        intake_path = tdir / "intake.yaml"
        if not (tdir.is_dir() and intake_path.exists()):
            continue
        data = config.load_yaml(intake_path.read_text(encoding="utf-8"))
        repo = data["target"]["repo"]
        paths = config.target_paths(root, tdir.name, repo)
        for fpath in sorted((tdir / "findings").glob("FIND-*.md")):
            doc = load_finding(fpath)
            if not doc.meta.advisory_url:
                continue
            ghsa = parse_ghsa_id(doc.meta.advisory_url)
            entry: dict[str, object] = {
                "repo": repo,
                "finding_id": doc.meta.id,
                "advisory_url": doc.meta.advisory_url,
                "ghsa": ghsa,
                "previous_state": doc.meta.external_state,
                "external_state": doc.meta.external_state,
                "online": online,
            }
            if online and ghsa:
                try:
                    fetched = fetcher(repo, ghsa)
                    state = _format_external(fetched)
                    if state:
                        doc.meta.external_state = state
                        entry["external_state"] = state
                        if state != entry["previous_state"]:
                            save_finding(fpath, doc)
                            with connect(root / "ledger.sqlite") as conn:
                                audit = current_audit(conn, repo)
                                upsert_finding(
                                    conn,
                                    repo,
                                    int(audit["id"]) if audit else None,
                                    doc.meta,
                                    str(fpath.relative_to(paths.root)),
                                )
                except Exception as exc:
                    entry["error"] = str(exc)
            elif online and not ghsa:
                entry["error"] = "advisory_url does not contain a GHSA id; skipped"
            with connect(root / "ledger.sqlite") as conn:
                record_audit_event(
                    root,
                    conn,
                    actor="cli",
                    action="ledger.sync",
                    repo=repo,
                    ref=doc.meta.id,
                    detail=f"online={online} external_state={entry['external_state']}",
                    journal_path=paths.journal,
                )
            summary.append(entry)
    return summary
