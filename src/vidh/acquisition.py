"""Code acquisition: pinned clone, published advisories, security-fix history, surface detection.

All network access here is read-only GET against public sources (git clone, `gh api` GET,
OSV read-only query). No target-system network access ever happens in this module.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .config import TargetPaths, detect_surfaces
from .errors import VidhError
from .schemas import Intake
from .textutil import now_iso

GIT_TIMEOUT = 300
GH_TIMEOUT = 60
FIX_GREP_PATTERNS = (
    "CVE-",
    "security",
    "vuln",
    "sanitiz",
    "bypass",
    "traversal",
    "injection",
    "escape",
    "auth",
)


def _run(argv: list[str], *, cwd: Path | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - argv list, shell=False, fixed read-only git/gh commands
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _git(repo_dir: Path, *args: str, timeout: int = GIT_TIMEOUT) -> subprocess.CompletedProcess[str]:
    return _run(["git", "-C", str(repo_dir), *args], timeout=timeout)


def clone_pinned(paths: TargetPaths, intake: Intake) -> dict[str, object]:
    """Clone the target (if needed) and pin the audit commit + latest release tag refs."""
    repo_name = intake.target.repo.split("/")[-1]
    dest = paths.src_dir / repo_name
    result: dict[str, object] = {"clone_dir": str(dest), "cloned": False, "commit": intake.scope.audit_commit}
    if shutil.which("git") is None:
        raise VidhError("git executable not found; cannot acquire target clone")

    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        proc = _run(
            ["git", "clone", "--filter=blob:none", "--quiet", intake.target.url, str(dest)],
            timeout=GIT_TIMEOUT,
        )
        if proc.returncode != 0:
            raise VidhError(f"git clone failed for {intake.target.url}: {proc.stderr.strip()[:400]}")
        result["cloned"] = True

    commit = intake.scope.audit_commit.strip()
    if not commit:
        proc = _git(dest, "rev-parse", "HEAD")
        commit = proc.stdout.strip() if proc.returncode == 0 else ""
    if commit:
        check = _git(dest, "rev-parse", "--verify", f"{commit}^{{commit}}")
        if check.returncode != 0:
            _git(dest, "fetch", "--quiet", "origin", commit)
            check = _git(dest, "rev-parse", "--verify", f"{commit}^{{commit}}")
        if check.returncode != 0:
            raise VidhError(f"audit commit {commit} not found in clone")
        _git(dest, "update-ref", "refs/vidh/audit", commit)
        _git(dest, "checkout", "--quiet", "--detach", commit)
        result["commit"] = commit

    tag = intake.scope.latest_release_tag.strip()
    if tag:
        verify = _git(dest, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
        if verify.returncode != 0:
            _git(dest, "fetch", "--quiet", "--tags", "origin")
            verify = _git(dest, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
        if verify.returncode == 0:
            tag_commit = verify.stdout.strip()
            _git(dest, "update-ref", "refs/vidh/release", tag_commit)
            result["latest_release_commit"] = tag_commit
        else:
            result["latest_release_warning"] = f"tag {tag} not found in clone"

    return result


def fetch_advisories(paths: TargetPaths, repo: str) -> dict[str, object]:
    """Fetch published advisories via the GitHub API (read-only GET), normalized to JSON."""
    out: dict[str, object] = {
        "repo": repo,
        "fetched_at": now_iso(),
        "offline": False,
        "source": "github:security-advisories",
        "advisories": [],
    }
    if shutil.which("gh") is None:
        out["error"] = "gh CLI not found; advisories not fetched"
        return out
    proc = _run(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/security-advisories"],
        timeout=GH_TIMEOUT,
    )
    if proc.returncode != 0:
        out["error"] = (proc.stderr or proc.stdout).strip()[:400]
        return out
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        out["error"] = f"could not parse gh output: {exc}"
        return out
    if isinstance(data, list) and data and all(isinstance(page, list) for page in data):
        advisories = [item for page in data for item in page]
    elif isinstance(data, list):
        advisories = data
    else:
        advisories = []
    normalized = []
    for a in advisories:
        if not isinstance(a, dict):
            continue
        normalized.append(
            {
                "ghsa_id": a.get("ghsa_id"),
                "cve_id": a.get("cve_id"),
                "summary": a.get("summary"),
                "severity": a.get("severity"),
                "cvss": (a.get("cvss") or {}).get("vector_string") if isinstance(a.get("cvss"), dict) else None,
                "cwes": [c.get("cwe_id") for c in a.get("cwes") or [] if isinstance(c, dict)],
                "published_at": a.get("published_at"),
                "html_url": a.get("html_url"),
            }
        )
    out["advisories"] = normalized
    out["count"] = len(normalized)
    return out


def mine_security_fixes(repo_dir: Path) -> list[dict[str, str]]:
    """Extract security-relevant commits from git history for recent-fix bypass mining."""
    if not (repo_dir / ".git").exists():
        return []
    argv = ["git", "-C", str(repo_dir), "log", "--no-merges", "--date=short", "-i", "-E", "-n", "300"]
    for pat in FIX_GREP_PATTERNS:
        argv += ["--grep", pat]
    argv += ["--format=%H%x1f%ad%x1f%s%x1e"]
    proc = _run(argv, timeout=GIT_TIMEOUT)
    if proc.returncode != 0:
        return []
    fixes: list[dict[str, str]] = []
    for record in proc.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record.strip():
            continue
        parts = record.split("\x1f")
        if len(parts) < 3:
            continue
        fixes.append({"commit": parts[0].strip(), "date": parts[1].strip(), "subject": parts[2].strip()})
    return fixes


def acquire(paths: TargetPaths, intake: Intake, *, offline: bool = False) -> dict[str, object]:
    """Run target acquisition and write research artifacts under the target workspace."""
    paths.ensure_dirs()
    repo_name = intake.target.repo.split("/")[-1]
    clone_dir = paths.src_dir / repo_name
    summary: dict[str, object] = {
        "offline": offline,
        "clone_dir": str(clone_dir),
        "advisories_path": str(paths.research_dir / "advisories.json"),
        "fixes_path": str(paths.research_dir / "fixes.json"),
    }

    advisories_path = paths.research_dir / "advisories.json"
    fixes_path = paths.research_dir / "fixes.json"

    if offline:
        summary["surfaces_detected"] = detect_surfaces(clone_dir if clone_dir.exists() else None)
        if not advisories_path.exists():
            payload = {
                "repo": intake.target.repo,
                "offline": True,
                "advisories": [],
                "note": "offline acquisition",
            }
            advisories_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        if not fixes_path.exists():
            fixes_path.write_text("[]\n", encoding="utf-8")
        summary["advisories"] = 0
        summary["fixes"] = 0
        return summary

    clone_info = clone_pinned(paths, intake)
    advisories = fetch_advisories(paths, intake.target.repo)
    advisories_path.write_text(json.dumps(advisories, indent=2) + "\n", encoding="utf-8")
    fixes = mine_security_fixes(clone_dir)
    fixes_path.write_text(json.dumps(fixes, indent=2) + "\n", encoding="utf-8")
    summary.update(
        {
            "clone": clone_info,
            "surfaces_detected": detect_surfaces(clone_dir),
            "advisories": len(advisories.get("advisories", [])),
            "fixes": len(fixes),
        }
    )
    return summary
