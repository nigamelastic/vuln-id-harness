"""Shared helpers for the vidh test suite."""

from __future__ import annotations

import json
from pathlib import Path

from vidh import config, dupcheck, workflow

REPO = "acme/widget"

DEFAULT_GATE: dict[str, object] = {
    "real": "pass",
    "novel": "pass",
    "impact": "pass",
    "quality": "pass",
    "attacker_gain": (
        "Server-side request forgery lets an authenticated attacker make the server fetch "
        "internal metadata endpoints (SSRF)."
    ),
    "counterevidence": (
        "A default-path control blocks the simple payload, but the bypass variant is demonstrated locally."
    ),
    "confidence": "High",
    "confidence_rationale": "Deterministic local PoC reproduces the boundary crossing; no mitigating control found.",
    "severity_change": "Lower if the URL fetch is admin-only; raise if chained with secret read-back.",
    "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "cvss_justification": "AV:N network endpoint; AC:L; PR:L low-priv user; UI:N; S:U; C:H internal data; I:N; A:N.",
    "cvss_anchors": (
        "Project anchor: prior advisory scored similar SSRF 6.5 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)."
    ),
    "cvss_checks": (
        "Checked over/under-scoring: no unproven RCE claim; confidential read limited to internal metadata."
    ),
    "verifier_verdict": (
        "Independent verifier re-ran the PoC from fresh context: reproduced; safe-path control stays safe."
    ),
    "disposition": "finding",
    "reason": "",
}

DEFAULT_NOVELTY = {
    "queries": [
        "repo:acme/widget widget_url internal fetch",
        "repo:acme/widget SSRF base_url",
        "repos/acme/widget/security-advisories",
        "OSV package pypi:widget",
    ],
    "matches": "none — no matching public issue/PR/advisory found",
    "assessment": "No prior report of the sibling sink; original advisory covers a different route.",
    "checked_at": "2026-12-28",
}


def add_target(root: Path, repo: str = REPO, **intake_overrides) -> None:
    kwargs = dict(
        repo=repo,
        url=f"https://github.com/{repo}",
        ecosystem="pypi",
        audit_commit="a" * 40,
        latest_tag="v1.2.3",
        latest_release_commit="b" * 40,
        channel="github-pvr",
        contact=f"https://github.com/{repo}/security/advisories/new",
        policy_url=f"https://github.com/{repo}/security/policy",
        cvss_version="3.1",
        ai_disclosure="true",
    )
    kwargs.update(intake_overrides)
    workflow.intake_add(root, **kwargs)


def start_audit(root: Path, repo: str = REPO, surfaces: tuple[str, ...] = ("web_sessions",)) -> Path:
    if not (root / "workspaces").exists():
        config.init_workspace(root)
    add_target(root, repo)
    workflow.audit_start(root, repo, offline=True, surfaces=list(surfaces))
    return config.resolve_target(root, repo)


def paths_for(root: Path, repo: str = REPO) -> config.TargetPaths:
    return config.resolve_target(root, repo)


def new_candidate(
    root: Path,
    repo: str = REPO,
    *,
    title: str = "Sibling URL fetch bypasses the SSRF guard (SSRF)",
    cls: str = "CWE-918 SSRF",
    component: str = "src/fetch.py:42 (fetch_url)",
    source: str = "card-03",
    summary: str = (
        "fetch_url accepts a user-controlled base_url and calls the plain HTTP client without the SSRF guard."
    ),
    preconditions: str = (
        "- Attacker position: low-priv authenticated user\n- Required config: default\n- Reachability: remote"
    ),
    root_cause: str = "The guard is applied in the sibling handler but the new fetch path calls the plain client.",
    bypass: bool = False,
    triaged: bool = True,
) -> str:
    doc = workflow.candidate_new(
        root,
        repo,
        title=title,
        cls=cls,
        component=component,
        source=source,
        summary=summary,
        preconditions=preconditions,
        root_cause=root_cause,
        bypass=bypass,
    )
    if triaged:
        workflow.candidate_advance(root, repo, doc.meta.id, "TRIAGED", hypothesis=summary, sink=component)
    return doc.meta.id


def stage_lab(
    root: Path,
    finding_id: str,
    repo: str = REPO,
    script: str = "print('VULN-MARKER: internal fetch reached 127.0.0.1 canary')\n",
    exit_code: int = 0,
) -> Path:
    paths = paths_for(root, repo)
    lab_dir = paths.labs_dir / finding_id
    poc_dir = lab_dir / "poc"
    poc_dir.mkdir(parents=True, exist_ok=True)
    (poc_dir / "test_poc.py").write_text(script, encoding="utf-8")
    if exit_code:
        script = script + f"\nraise SystemExit({exit_code})\n"
        (poc_dir / "test_poc.py").write_text(script, encoding="utf-8")
    lab = {
        "name": finding_id,
        "command": ["{python}", "poc/test_poc.py"],
        "cwd": f"labs/{finding_id}",
        "poc_path": f"labs/{finding_id}/poc/test_poc.py",
        "timeout_sec": 30,
    }
    lab_file = lab_dir / "lab.json"
    lab_file.write_text(json.dumps(lab, indent=2), encoding="utf-8")
    return lab_file


def verify_simple(root: Path, finding_id: str, repo: str = REPO, **lab_kwargs) -> dict:
    stage_lab(root, finding_id, repo=repo, **lab_kwargs)
    return workflow.verify_candidate(root, repo, finding_id)


def stage_patch(root: Path, finding_id: str, repo: str = REPO, content: str | None = None) -> str:
    paths = paths_for(root, repo)
    paths.patches_dir.mkdir(parents=True, exist_ok=True)
    rel = f"patches/{finding_id}.patch"
    (paths.base / rel).write_text(
        content or "--- a/src/fetch.py\n+++ b/src/fetch.py\n@@ -1 +1 @@\n-old\n+new\n", encoding="utf-8"
    )
    return rel


def record_novelty(root: Path, finding_id: str, novelty: dict | None = None, repo: str = REPO) -> None:
    paths = paths_for(root, repo)
    nfile = paths.research_dir / "dupcheck-record.json"
    nfile.parent.mkdir(parents=True, exist_ok=True)
    nfile.write_text(json.dumps(novelty or DEFAULT_NOVELTY, indent=2), encoding="utf-8")
    dupcheck.run_dup_check(root, repo, finding_id, results_file=nfile)


def to_fix_tested(root: Path, finding_id: str, repo: str = REPO, *, novelty: dict | None = None) -> dict[str, str]:
    verify_simple(root, finding_id, repo=repo)
    record_novelty(root, finding_id, novelty, repo=repo)
    patch_rel = stage_patch(root, finding_id, repo=repo)
    workflow.candidate_advance(
        root,
        repo,
        finding_id,
        "FIX-TESTED",
        patch=patch_rel,
        regression_result="PoC fails before patch, passes after patch",
    )
    return {"patch": patch_rel}


def gate_kwargs(overrides: dict | None = None) -> dict:
    data = dict(DEFAULT_GATE)
    if overrides:
        data.update(overrides)
    return data


def make_finding(
    root: Path,
    repo: str = REPO,
    *,
    gate_overrides: dict | None = None,
    candidate_kwargs: dict | None = None,
    novelty: dict | None = None,
) -> tuple[str, dict]:
    paths = start_audit(root, repo)
    cand = candidate_kwargs or {}
    fid = new_candidate(root, repo, **cand)
    verify_simple(root, fid, repo=repo)
    record_novelty(root, fid, novelty, repo=repo)
    patch_rel = stage_patch(root, fid, repo=repo)
    kw = gate_kwargs(gate_overrides)
    if candidate_kwargs and candidate_kwargs.get("bypass"):
        kw.setdefault("bypass", True)
        kw.setdefault("fix_original", "CVE-2026-0001 fix in sibling route")
        kw.setdefault("fix_retest", "PoC re-run on fixed code: still reproduces (bypass confirmed)")
        kw.setdefault("fix_adjacent", "Tried encoding/case/alt-entry variants; all documented")
        kw.setdefault("fix_depth", "surface")
        kw.setdefault("fix_verdict", "incomplete-fix confirmed")
    workflow.candidate_gate(
        root, repo, fid, patch=patch_rel, regression_result="PoC fails before patch, passes after patch", **kw
    )
    return fid, paths
