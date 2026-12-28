"""Offline end-to-end replay of a fixture (known filed finding) through the full pipeline."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from . import config, dupcheck, report, workflow
from .errors import VidhError

REQUIRED_FIXTURE_KEYS = ("name", "intake", "candidate", "lab", "gate", "expected")


def load_fixture(fixture_dir: Path | str) -> tuple[Path, dict]:
    fixture_dir = Path(fixture_dir).expanduser().resolve()
    fpath = fixture_dir / "fixture.json"
    if not fpath.exists():
        raise VidhError(f"fixture.json not found in {fixture_dir}")
    data = json.loads(fpath.read_text(encoding="utf-8"))
    missing = [k for k in REQUIRED_FIXTURE_KEYS if k not in data]
    if missing:
        raise VidhError(f"fixture {fixture_dir.name} missing keys: {', '.join(missing)}")
    return fixture_dir, data


def _copy_tree(src: Path, dst: Path) -> None:
    if not src.is_dir():
        raise VidhError(f"fixture PoC directory missing: {src}")
    shutil.copytree(src, dst, dirs_exist_ok=True)


def _copy_patch(fixture_dir: Path, patch_rel: str, paths: config.TargetPaths, finding_id: str) -> str:
    src = fixture_dir / patch_rel
    if not src.is_file():
        raise VidhError(f"fixture patch missing: {src}")
    dst = paths.patches_dir / f"{finding_id}.patch"
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    return str(dst.relative_to(paths.base))


def run_replay(
    fixture_dir: Path | str,
    *,
    workspace: Path | str | None = None,
    keep: bool = False,
) -> dict:
    fixture_dir, fx = load_fixture(fixture_dir)
    errors: list[str] = []
    checks: dict[str, bool] = {}

    temp_dir: str | None = None
    if workspace is not None:
        root = Path(workspace).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
        cleanup = False
    else:
        temp_dir = tempfile.mkdtemp(prefix="vidh-replay-")
        root = Path(temp_dir).resolve()
        cleanup = not keep

    try:
        config.init_workspace(root)
        intake_fx = fx["intake"]
        repo = intake_fx["repo"]
        workflow.intake_add(
            root,
            repo=repo,
            url=intake_fx.get("url"),
            ecosystem=intake_fx.get("ecosystem", "unknown"),
            default_branch=intake_fx.get("default_branch", "main"),
            audit_commit=intake_fx.get("audit_commit", ""),
            latest_tag=intake_fx.get("latest_tag", ""),
            latest_release_commit=intake_fx.get("latest_release_commit", ""),
            channel=intake_fx["channel"],
            contact=intake_fx["contact"],
            policy_url=intake_fx.get("policy_url", ""),
            cna=intake_fx.get("cna", "unknown"),
            cvss_version=intake_fx.get("cvss_version", "3.1"),
            ai_disclosure=intake_fx.get("ai_disclosure", "unknown"),
        )
        workflow.audit_start(root, repo, offline=True, surfaces=fx.get("surfaces", []))

        cand = fx["candidate"]
        doc = workflow.candidate_new(
            root,
            repo,
            title=cand["title"],
            cls=cand["class"],
            component=cand["component"],
            source=cand.get("source", "hypothesis"),
            summary=cand.get("summary", ""),
            preconditions=cand.get("preconditions", ""),
            root_cause=cand.get("root_cause", ""),
            bypass=bool(cand.get("bypass", False)),
        )
        finding_id = doc.meta.id
        slug = config.slugify_repo(repo)
        paths = config.target_paths(root, slug, repo)

        doc = workflow.candidate_advance(
            root,
            repo,
            finding_id,
            "TRIAGED",
            hypothesis=cand.get("summary", ""),
            sink=cand["component"],
        )

        # Stage the PoC in the workspace lab directory and write lab.json.
        lab_fx = dict(fx["lab"])
        lab_rel = f"labs/{finding_id}"
        cwd = lab_fx.get("cwd", lab_rel).replace("{finding_id}", finding_id)
        lab_fx["cwd"] = cwd
        poc_src = fixture_dir / fx.get("poc_dir", "poc")
        _copy_tree(poc_src, paths.base / cwd / "poc")
        if lab_fx.get("poc_path"):
            lab_fx["poc_path"] = lab_fx["poc_path"].replace("{finding_id}", finding_id)
        lab_dir = paths.labs_dir / finding_id
        lab_dir.mkdir(parents=True, exist_ok=True)
        lab_file = lab_dir / "lab.json"
        lab_file.write_text(json.dumps(lab_fx, indent=2) + "\n", encoding="utf-8")

        verify_res = workflow.verify_candidate(root, repo, finding_id, lab_path=str(lab_file))
        observed = str(verify_res["observed"])
        missing_obs = [s for s in fx.get("observed_contains", []) if s not in observed]
        checks["poc_observed_markers"] = not missing_obs
        if missing_obs:
            errors.append(f"PoC observed output missing expected markers: {missing_obs}")

        gate = fx["gate"]
        patch_rel = _copy_patch(fixture_dir, gate.get("patch", fx.get("patch_file")), paths, finding_id)

        # Offline duplicate check with the fixture's recorded novelty record.
        novelty_file = paths.research_dir / "dupcheck-record.json"
        novelty_file.write_text(json.dumps(gate["novelty"], indent=2) + "\n", encoding="utf-8")
        dupcheck.run_dup_check(root, repo, finding_id, results_file=novelty_file)

        gates_fx = gate["gates"]
        ce = gate["counterevidence"]
        fix = gate.get("fix_verification") or {}
        doc = workflow.candidate_gate(
            root,
            repo,
            finding_id,
            real=gates_fx["real"],
            novel=gates_fx["novel"],
            impact=gates_fx["impact"],
            quality=gates_fx["quality"],
            attacker_gain=cand.get("attacker_gain"),
            counterevidence=ce["strongest_case_against"],
            confidence=gate["confidence"],
            confidence_rationale=ce["rationale"],
            severity_change=ce["severity_change"],
            cvss=gate["cvss"],
            cvss_justification=gate["cvss_justification"],
            cvss_anchors=gate["cvss_anchors"],
            cvss_checks=gate["cvss_checks"],
            verifier_verdict=gate["verifier_verdict"],
            bypass=bool(cand.get("bypass", False)),
            fix_original=fix.get("original"),
            fix_retest=fix.get("retest"),
            fix_adjacent=fix.get("adjacent"),
            fix_depth=fix.get("depth"),
            fix_verdict=fix.get("verdict"),
            patch=patch_rel,
            regression_result=gate.get("regression_result"),
            disposition=gate.get("disposition", "finding"),
            reason=gate.get("reason", ""),
        )

        expected = fx["expected"]
        checks["status"] = doc.meta.status == expected["status"]
        if not checks["status"]:
            errors.append(f"status {doc.meta.status} != expected {expected['status']}")
        exp_gates = expected.get("gates", {})
        got_gates = doc.meta.gates.model_dump()
        checks["gates"] = all(got_gates.get(k) == v for k, v in exp_gates.items())
        if not checks["gates"]:
            errors.append(f"gates {got_gates} != expected {exp_gates}")
        checks["cvss"] = doc.meta.cvss == expected.get("cvss", gate["cvss"])
        if not checks["cvss"]:
            errors.append(f"cvss {doc.meta.cvss} != expected {expected.get('cvss')}")

        report_path = ""
        handoff_info: dict = {}
        if doc.meta.status == "FINDING":
            report_path_obj = report.generate_report(root, repo, finding_id)
            report_path = str(report_path_obj)
            report_text = report_path_obj.read_text(encoding="utf-8")
            section_count = sum(1 for line in report_text.splitlines() if line.startswith("## "))
            expected_sections = int(expected.get("report_sections", 10))
            checks["report_sections"] = section_count == expected_sections and all(
                h in report_text for h in report.REPORT_HEADINGS
            )
            if not checks["report_sections"]:
                errors.append(f"report has {section_count} numbered sections, expected {expected_sections}")

            handoffs = report.make_handoff(root, repo, finding_id)
            handoff_info = handoffs[0]
            hdir = Path(handoff_info["handoff_dir"])
            missing_files = [f for f in expected.get("handoff_files", []) if not (hdir / f).exists()]
            checks["handoff_files"] = not missing_files
            if missing_files:
                errors.append(f"handoff missing files: {missing_files}")
            checks["no_signed_off_created"] = not (hdir / "SIGNED-OFF").exists()
            if not checks["no_signed_off_created"]:
                errors.append("handoff must never create SIGNED-OFF (human-only)")
        elif doc.meta.status != expected.get("status"):
            errors.append(f"unexpected non-FINDING status {doc.meta.status}")

        passed = all(checks.values()) and not errors
        return {
            "fixture": fx["name"],
            "passed": passed,
            "checks": checks,
            "errors": errors,
            "finding_id": finding_id,
            "status": doc.meta.status,
            "cvss": doc.meta.cvss,
            "workspace": str(root) if not cleanup else None,
            "workspace_cleaned": cleanup,
            "report": report_path,
            "handoff_dir": handoff_info.get("handoff_dir", ""),
            "verified_exit_code": verify_res["exit_code"],
            "canary_hits": verify_res["canary_hits"],
        }
    finally:
        if cleanup and temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
