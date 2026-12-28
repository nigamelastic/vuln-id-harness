"""Workspace configuration, layout, target resolution, and surface detection heuristics."""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from .errors import NotFoundError, VidhError
from .journal import append_journal
from .schemas import Intake, dump_yaml, load_yaml
from .textutil import now_iso, slugify_repo

CONFIG_FILENAME = "vidh.yaml"
SEED_DIR = Path(__file__).parent / "seed"

SURFACE_TAGS = ("web_sessions", "url_fetch", "parsers_files", "oauth", "mcp_agent")

_SURFACE_PATTERNS: dict[str, re.Pattern[str]] = {
    "web_sessions": re.compile(
        r"\b(?:flask|fastapi|django|tornado|starlette|express|next\.?js|nextjs|rails|sinatra|"
        r"session|cookie|csrf|middleware|wsgi|asgi|add_route|router\.(?:get|post))\b",
        re.IGNORECASE,
    ),
    "url_fetch": re.compile(
        r"\b(?:requests\.(?:get|post|request)|httpx|urllib|urlopen|http\.get|http\.post|"
        r"http\.newrequest|fetch\(|axios|base_url|webhook|redirect|ssrf|urlparse|urlsplit)\b",
        re.IGNORECASE,
    ),
    "parsers_files": re.compile(
        r"\b(?:upload|multipart|zipfile|tarfile|\.extract(?:all)?\(|path\.join|os\.path|"
        r"pathlib|archive|mimetypes|send_file|open\(|file_upload|unlink|rename)\b",
        re.IGNORECASE,
    ),
    "oauth": re.compile(r"\b(?:oauth|oidc|openid|jwt|saml|sso|pkce|id_token|access_token)\b", re.IGNORECASE),
    "mcp_agent": re.compile(
        r"\b(?:mcp|model context protocol|tool_call|tools/call|langchain|agent(?:ic)?|"
        r"prompt_template|llm)\b",
        re.IGNORECASE,
    ),
}

_SCAN_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".rb",
    ".java",
    ".kt",
    ".rs",
    ".php",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".cs",
    ".md",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".tox", ".mypy_cache"}


@dataclass(frozen=True)
class TargetPaths:
    root: Path
    slug: str
    repo: str
    base: Path

    @property
    def intake(self) -> Path:
        return self.base / "intake.yaml"

    @property
    def plan(self) -> Path:
        return self.base / "plan.json"

    @property
    def journal(self) -> Path:
        return self.base / "journal.md"

    @property
    def findings_dir(self) -> Path:
        return self.base / "findings"

    @property
    def labs_dir(self) -> Path:
        return self.base / "labs"

    @property
    def patches_dir(self) -> Path:
        return self.base / "patches"

    @property
    def research_dir(self) -> Path:
        return self.base / "research"

    @property
    def report_dir(self) -> Path:
        return self.base / "report"

    @property
    def handoff_dir(self) -> Path:
        return self.base / "handoff"

    @property
    def src_dir(self) -> Path:
        return self.base / "src"

    @property
    def briefs_dir(self) -> Path:
        return self.base / "briefs"

    @property
    def audit_report(self) -> Path:
        return self.base / "AUDIT-REPORT.md"

    @property
    def sweep_brief(self) -> Path:
        return self.base / "SWEEP-BRIEF.md"

    def ensure_dirs(self) -> None:
        for d in (
            self.base,
            self.findings_dir,
            self.labs_dir,
            self.patches_dir,
            self.research_dir,
            self.report_dir,
            self.handoff_dir,
            self.src_dir,
            self.briefs_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)


def workspace_paths(root: Path | str) -> Path:
    return Path(root).expanduser().resolve()


def init_workspace(root: Path | str, *, actor: str = "cli") -> dict[str, object]:
    """Scaffold a workspace root; idempotent (safe to re-run)."""
    from .ledger import init_db

    root = workspace_paths(root)
    root.mkdir(parents=True, exist_ok=True)
    created: list[str] = []

    patterns_dst = root / "patterns"
    seed_patterns = SEED_DIR / "patterns"
    if not (patterns_dst / "cards").exists():
        if not seed_patterns.exists():  # pragma: no cover - packaging error
            raise VidhError(f"seed pattern library missing at {seed_patterns}")
        shutil.copytree(seed_patterns, patterns_dst, dirs_exist_ok=True)
        created.append("patterns")
    (root / "workspaces").mkdir(exist_ok=True)

    cfg = root / CONFIG_FILENAME
    if not cfg.exists():
        cfg.write_text(
            dump_yaml(
                {
                    "schema_version": 1,
                    "patterns_dir": "patterns",
                    "workspace_root": "workspaces",
                    "created_at": now_iso(),
                }
            )
            + "\n",
            encoding="utf-8",
        )
        created.append(CONFIG_FILENAME)

    ledger_path = root / "ledger.sqlite"
    was_new = not ledger_path.exists()
    init_db(ledger_path)
    if was_new:
        created.append("ledger.sqlite")

    append_journal(
        root / "journal.md",
        actor=actor,
        action="workspace.init",
        target="-",
        ref=CONFIG_FILENAME,
        detail=f"initialized workspace (created: {', '.join(created) or 'nothing'})",
    )
    return {"root": str(root), "created": created, "ledger": str(ledger_path), "patterns": str(patterns_dst)}


def is_initialized(root: Path | str) -> bool:
    root = Path(root)
    return (root / CONFIG_FILENAME).exists() and (root / "ledger.sqlite").exists()


def require_initialized(root: Path | str) -> Path:
    root = workspace_paths(root)
    if not is_initialized(root):
        raise VidhError(f"workspace at {root} is not initialized — run `vidh init` first")
    return root


def target_paths(root: Path | str, slug: str, repo: str) -> TargetPaths:
    root = workspace_paths(root)
    return TargetPaths(root=root, slug=slug, repo=repo, base=root / "workspaces" / slug)


def resolve_target(root: Path | str, target: str) -> TargetPaths:
    """Resolve a target by slug, repo name, or owner/name to its workspace paths."""
    root = workspace_paths(root)
    if "/" in target:
        repo = target.strip()
        slug = slugify_repo(repo)
        paths = target_paths(root, slug, repo)
        if paths.intake.exists():
            return paths
        raise NotFoundError(f"target {target} not found at {paths.intake} — run `vidh intake add {target}`")
    workspaces = root / "workspaces"
    if workspaces.exists():
        for d in sorted(workspaces.iterdir()):
            if d.is_dir() and d.name == target:
                intake = d / "intake.yaml"
                if intake.exists():
                    data = load_yaml(intake.read_text(encoding="utf-8"))
                    return target_paths(root, d.name, data["target"]["repo"])
    raise NotFoundError(f"target {target!r} not found in {workspaces}")


def load_intake(paths: TargetPaths) -> Intake:
    if not paths.intake.exists():
        raise NotFoundError(f"intake.yaml missing for target {paths.repo} ({paths.intake})")
    data = load_yaml(paths.intake.read_text(encoding="utf-8"))
    return Intake.model_validate(data)


def save_intake(paths: TargetPaths, intake: Intake) -> Path:
    paths.base.mkdir(parents=True, exist_ok=True)
    paths.intake.write_text(dump_yaml(intake.model_dump(by_alias=True)) + "\n", encoding="utf-8")
    return paths.intake


def next_finding_id(paths: TargetPaths) -> str:
    highest = 0
    pattern = re.compile(rf"^FIND-{re.escape(paths.slug)}-(\d{{3}})\.md$")
    if paths.findings_dir.exists():
        for p in paths.findings_dir.iterdir():
            m = pattern.match(p.name)
            if m:
                highest = max(highest, int(m.group(1)))
    return f"FIND-{paths.slug}-{highest + 1:03d}"


def finding_path(paths: TargetPaths, finding_id: str) -> Path:
    p = paths.findings_dir / f"{finding_id}.md"
    if not p.exists():
        raise NotFoundError(f"finding {finding_id} not found under {paths.findings_dir}")
    return p


def detect_surfaces(repo_dir: Path | None, *, max_files: int = 600, max_bytes: int = 60_000) -> list[str]:
    """Heuristic surface profile from a target clone (or empty set if no clone is available)."""
    if repo_dir is None or not Path(repo_dir).exists():
        return []
    found: set[str] = set()
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(repo_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".git")]
        for name in filenames:
            if scanned >= max_files:
                break
            p = Path(dirpath) / name
            if p.suffix.lower() not in _SCAN_EXTENSIONS:
                continue
            try:
                if p.stat().st_size > max_bytes * 4:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")[:max_bytes]
            except OSError:
                continue
            scanned += 1
            for tag, pat in _SURFACE_PATTERNS.items():
                if tag not in found and pat.search(text):
                    found.add(tag)
        if scanned >= max_files:
            break
    return [t for t in SURFACE_TAGS if t in found]


def detect_surfaces_from_path(root: Path | str, repo: str) -> list[str]:
    slug = slugify_repo(repo)
    src_dir = workspace_paths(root) / "workspaces" / slug / "src" / repo.split("/")[-1]
    return detect_surfaces(src_dir if src_dir.exists() else None)
