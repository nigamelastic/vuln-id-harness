"""Report generation, human handoff package, and tracker export (local files only)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from . import config
from .errors import GateError, NotFoundError
from .findings import (
    FIX_VERIFICATION,
    NOVELTY,
    PRECONDITIONS,
    REPRODUCTION,
    ROOT_CAUSE,
    SEVERITY,
    SUMMARY,
    FindingDoc,
    load_finding,
    parse_kv,
    save_finding,
)
from .gates import validate_finding
from .ledger import connect, current_audit, record_audit_event, upsert_finding
from .schemas import Intake
from .textutil import is_placeholder, now_iso, one_line

REPORT_HEADINGS = [
    "## 1. Summary",
    "## 2. Affected component / version",
    "## 3. Preconditions / threat model",
    "## 4. Impact",
    "## 5. Proof of concept (local, deterministic)",
    "## 6. Root cause",
    "## 7. Suggested fix + regression test",
    "## 8. Severity (CVSS) + CWE",
    "## 9. Duplicate / prior-art check",
    "## 10. Disclosure / credit",
]

ROOT_CAUSE_LINE_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:Root cause\s*\d+|Additional root cause|Second root cause|Code path)\s*:"
)


def count_root_causes(doc: FindingDoc) -> int:
    section = doc.get_section("root cause") or ""
    return max(1, len(ROOT_CAUSE_LINE_RE.findall(section)))


def _evidence_block(doc: FindingDoc, key: str) -> str:
    kv = parse_kv(doc.get_section("four gates"))
    return kv.get(key, "") or "recorded"


def render_report(doc: FindingDoc, intake: Intake) -> str:
    meta = doc.meta
    disc = intake.disclosure
    ai_line = {
        True: "AI assistance was used; the reporter reviewed the outputs and can answer follow-up questions.",
        False: "Per project policy, AI assistance disclosure is not required for this project.",
        "true": "AI assistance was used; the reporter reviewed the outputs and can answer follow-up questions.",
        "false": "Per project policy, AI assistance disclosure is not required for this project.",
    }.get(
        disc.ai_disclosure_required,
        "AI assistance: disclose per project policy (intake records 'unknown' — verify policy).",
    )

    lines = [
        f"# {doc.title}",
        "",
        "> DRAFT — prepared by vidh. HUMAN REVIEWS AND SUBMITS via the target's documented private channel.",
        "> Never open a public issue/PR with vulnerability details.",
        "",
        REPORT_HEADINGS[0],
        "",
        (doc.get_section(SUMMARY) or "").strip() or "<missing summary>",
        "",
        REPORT_HEADINGS[1],
        "",
        f"- Project: {intake.target.repo}",
        f"- Component: {meta.component}",
        f"- Audited commit: `{meta.audit_commit or intake.scope.audit_commit}`",
        f"- Latest release/tag checked: `{meta.latest_release_checked or intake.scope.latest_release_tag}`",
        "- Affected versions: observed on the cited commit and tag above; full range to be confirmed by maintainers",
        "- Deployment / config preconditions: see §3",
        "",
        REPORT_HEADINGS[2],
        "",
        (doc.get_section(PRECONDITIONS) or "").strip(),
        "",
        REPORT_HEADINGS[3],
        "",
        (meta.attacker_gain or "<missing attacker gain>").strip(),
        "",
        REPORT_HEADINGS[4],
        "",
        (doc.get_section(REPRODUCTION) or "").strip(),
        "",
        REPORT_HEADINGS[5],
        "",
        (doc.get_section(ROOT_CAUSE) or "").strip(),
        "",
        REPORT_HEADINGS[6],
        "",
        f"- Proposed patch: `{meta.patch_path or '<missing>'}`",
        f"- Regression test result: {one_line(meta.regression_result or '<missing>')}",
        "",
        (doc.get_section(FIX_VERIFICATION) or "").strip(),
        "",
        REPORT_HEADINGS[7],
        "",
        f"- CVSS: `{meta.cvss}`",
        f"- CWE / class: {meta.cls}",
        f"- Confidence: {meta.confidence or 'unknown'}",
        "",
        (doc.get_section(SEVERITY) or "").strip(),
        "",
        REPORT_HEADINGS[8],
        "",
        (doc.get_section(NOVELTY) or "").strip(),
        "",
        REPORT_HEADINGS[9],
        "",
        f"- Intended channel: {disc.channel} — {disc.contact} (policy: {disc.policy_url or 'see project SECURITY.md'})",
        "- Reporter credit: `nigamelastic` (Kshitij Nigam) unless otherwise requested",
        f"- AI assistance: {ai_line}",
        "- Note: keep private until the advisory is published; request/assign a CVE via the project's CNA if accepted.",
        "- Submitted by: HUMAN REVIEWER (the harness never submits; a human-created SIGNED-OFF file is required)",
        "",
    ]
    return "\n".join(lines).rstrip() + "\n"


def generate_report(
    root: str | Path,
    target: str,
    finding_id: str,
    *,
    human_override: str | None = None,
) -> Path:
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    intake = config.load_intake(paths)
    path = config.finding_path(paths, finding_id)
    doc = load_finding(path)
    if doc.meta.status != "FINDING":
        raise GateError(f"report gen requires status FINDING (current: {doc.meta.status})")
    errors = validate_finding(doc)
    if errors:
        raise GateError("finding does not satisfy validation: " + "; ".join(errors))

    rc_count = count_root_causes(doc)
    if rc_count > 1 and not (human_override or doc.meta.human_override):
        raise GateError(
            f"one-root-cause guard: finding lists {rc_count} root causes; bundle reports are refused "
            "without an explicit human override record (`--human-override 'name: reason'`)"
        )
    if human_override and not doc.meta.human_override:
        doc.meta.human_override = human_override.strip()
        save_finding(path, doc)
        with connect(root / "ledger.sqlite") as conn:
            audit = current_audit(conn, paths.repo)
            upsert_finding(
                conn,
                paths.repo,
                int(audit["id"]) if audit else None,
                doc.meta,
                str(path.relative_to(paths.root)),
            )
            record_audit_event(
                root,
                conn,
                actor="human",
                action="report.override",
                repo=paths.repo,
                ref=finding_id,
                detail=f"human_override={one_line(human_override)}",
                journal_path=paths.journal,
            )

    report_dir = paths.report_dir / finding_id
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "REPORT.md"
    report_path.write_text(render_report(doc, intake), encoding="utf-8")
    metadata = {
        "id": doc.meta.id,
        "target": paths.repo,
        "title": doc.title,
        "status": doc.meta.status,
        "class": doc.meta.cls,
        "component": doc.meta.component,
        "audit_commit": doc.meta.audit_commit,
        "latest_release_checked": doc.meta.latest_release_checked,
        "cvss": doc.meta.cvss,
        "confidence": doc.meta.confidence,
        "gates": doc.meta.gates.model_dump(),
        "poc_path": doc.meta.poc_path,
        "patch_path": doc.meta.patch_path,
        "generated_at": now_iso(),
        "report": str(report_path.relative_to(paths.base)),
    }
    (report_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    with connect(root / "ledger.sqlite") as conn:
        record_audit_event(
            root,
            conn,
            actor="cli",
            action="report.gen",
            repo=paths.repo,
            ref=finding_id,
            detail=f"report={report_path.relative_to(paths.root)}",
            journal_path=paths.journal,
        )
    return report_path


def _copy_if_exists(src: Path, dst: Path) -> bool:
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        return True
    return False


def _resolve_artifact(paths: config.TargetPaths, recorded: str | None) -> Path | None:
    if not recorded or is_placeholder(recorded):
        return None
    p = Path(recorded)
    candidates = [p] if p.is_absolute() else [paths.base / p, paths.root / p]
    for cand in candidates:
        if cand.exists() and cand.is_file():
            return cand
    return None


def make_handoff(root: str | Path, target: str, finding_id: str | None = None) -> list[dict]:
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    intake = config.load_intake(paths)
    docs: list[FindingDoc] = []
    if finding_id:
        docs = [load_finding(config.finding_path(paths, finding_id))]
    else:
        for p in sorted(paths.findings_dir.glob("FIND-*.md")):
            d = load_finding(p)
            if d.meta.status == "FINDING":
                docs.append(d)
    if not docs:
        raise NotFoundError("no FINDING candidates to hand off (file a candidate through all four gates first)")
    results: list[dict] = []
    for doc in docs:
        if doc.meta.status != "FINDING":
            raise GateError(f"{doc.meta.id} is {doc.meta.status}; only FINDING candidates can be handed off")
        fid = doc.meta.id
        report_md = paths.report_dir / fid / "REPORT.md"
        if not report_md.exists():
            generate_report(root, target, fid)
        dest = paths.handoff_dir / fid
        dest.mkdir(parents=True, exist_ok=True)
        files: list[Path] = []
        shutil.copyfile(report_md, dest / "REPORT.md")
        files.append(dest / "REPORT.md")

        poc_art = _resolve_artifact(paths, doc.meta.poc_path)
        if poc_art is not None:
            poc_dst = dest / "POC" / poc_art.name
            _copy_if_exists(poc_art, poc_dst)
            files.append(poc_dst)
            lab_dir = paths.labs_dir / fid
            if lab_dir.is_dir():
                for extra in sorted(lab_dir.rglob("*")):
                    if extra.is_file() and extra.name != "last-run.log":
                        rel = extra.relative_to(lab_dir)
                        target_file = dest / "POC" / rel
                        target_file.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(extra, target_file)
                        files.append(target_file)
        patch_art = _resolve_artifact(paths, doc.meta.patch_path)
        if patch_art is not None:
            _copy_if_exists(patch_art, dest / "PATCH.diff")
            files.append(dest / "PATCH.diff")

        disc = intake.disclosure
        checklist = "\n".join(
            [
                f"# Handoff checklist — {fid}",
                "",
                f"Target: {intake.target.repo}",
                f"Disclosure channel: {disc.channel} — {disc.contact}",
                f"Policy URL: {disc.policy_url or 'see project SECURITY.md'}",
                f"CVSS version required: {disc.cvss_version}",
                f"AI disclosure required: {disc.ai_disclosure_required}",
                "",
                "- [ ] I reviewed REPORT.md for accuracy and no speculation",
                "- [ ] I re-ran the PoC locally and observed the recorded output",
                "- [ ] I verified the proposed patch + regression result",
                "- [ ] I re-checked novelty/duplicates (private duplicates are invisible)",
                "- [ ] I confirmed the disclosure channel/policy is still current",
                "- [ ] I confirmed no third-party systems were touched (local labs only)",
                "- [ ] I confirmed no public issue/PR/PoC will be posted before publication",
                "- [ ] I will credit `nigamelastic` (Kshitij Nigam) unless otherwise requested",
                "",
                "The harness has NO network submission path. Human submits via the documented private channel.",
                "",
            ]
        )
        (dest / "CHECKLIST.md").write_text(checklist, encoding="utf-8")
        files.append(dest / "CHECKLIST.md")

        steps = "\n".join(
            [
                f"# Human submission steps — {fid}",
                "",
                "1. Read `REPORT.md`, `POC/`, and `PATCH.diff` in this directory.",
                "2. Re-run the PoC locally and confirm the observed output matches the report.",
                "3. Verify the submission channel is still current: "
                f"{disc.channel} — {disc.contact} ({disc.policy_url or 'project SECURITY.md'}).",
                "4. If you approve, create `SIGNED-OFF` in this directory yourself with your name, date, and "
                "the exact files you approve. The harness never creates it and never submits anything.",
                "5. Submit privately via the project's documented channel (never a public issue/PR).",
                "6. After filing, record the filing manually and update the tracker; keep details private "
                "until the advisory is published.",
                "",
                "No API call, email, or submission command exists in vidh by design.",
                "",
            ]
        )
        (dest / "SUBMISSION-STEPS.md").write_text(steps, encoding="utf-8")
        files.append(dest / "SUBMISSION-STEPS.md")

        meta_out = {
            "id": fid,
            "target": intake.target.repo,
            "disclosure_channel": disc.channel,
            "contact": disc.contact,
            "policy_url": disc.policy_url,
            "cvss": doc.meta.cvss,
            "gates": doc.meta.gates.model_dump(),
            "human_signoff_required": str(dest / "SIGNED-OFF"),
            "created_at": now_iso(),
        }
        (dest / "metadata.json").write_text(json.dumps(meta_out, indent=2) + "\n", encoding="utf-8")
        files.append(dest / "metadata.json")

        with connect(root / "ledger.sqlite") as conn:
            record_audit_event(
                root,
                conn,
                actor="cli",
                action="handoff",
                repo=paths.repo,
                ref=fid,
                detail=f"handoff_dir={dest.relative_to(paths.root)} human_submits=true",
                journal_path=paths.journal,
            )
        results.append(
            {
                "finding_id": fid,
                "handoff_dir": str(dest),
                "files": [str(f) for f in files],
                "signed_off": (dest / "SIGNED-OFF").exists(),
            }
        )
    return results


def export_findings_markdown(root: str | Path, target: str | None = None, *, include_learnings: bool = True) -> str:
    """FINDINGS.md-compatible table export across targets (or one target)."""
    from .learnings import list_learnings

    root = config.require_initialized(root)
    if target:
        entries = [config.resolve_target(root, target)]
    else:
        entries = []
        for d in sorted((root / "workspaces").iterdir()):
            if d.is_dir() and (d / "intake.yaml").exists():
                data = config.load_yaml((d / "intake.yaml").read_text(encoding="utf-8"))
                entries.append(config.target_paths(root, d.name, data["target"]["repo"]))
    lines = [
        "# FINDINGS — exported by vidh",
        "",
        "| ID | Target | Finding | Class | CVSS | Status | Gates (R/N/I/Q) | Report |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for paths in entries:
        for p in sorted(paths.findings_dir.glob("FIND-*.md")):
            d = load_finding(p)
            g = d.meta.gates
            gate_str = "/".join((g.real or "-", g.novel or "-", g.impact or "-", g.quality or "-"))
            report_rel = (
                f"report/{d.meta.id}/REPORT.md" if (paths.report_dir / d.meta.id / "REPORT.md").exists() else "—"
            )
            lines.append(
                f"| {d.meta.id} | {paths.repo} | {one_line(d.title)} | {d.meta.cls} | {d.meta.cvss or '—'} | "
                f"{d.meta.status} | {gate_str} | {report_rel} |"
            )
    if include_learnings:
        learnings = list_learnings(root, target=target, limit=200)
        if learnings:
            lines += ["", "## Learnings", ""]
            for item in learnings:
                if "raw" in item:
                    lines.append(f"- {item['raw']}")
                elif "scope" in item:
                    lines.append(f"- {item['ts']} [{item['scope']}/{item['kind']}] {item['title']} — {item['lesson']}")
                else:
                    ts = item.get("ts", "")
                    kind = item.get("kind", "note")
                    title = item.get("title", "")
                    lesson = item.get("lesson", "")
                    lines.append(f"- {ts} [{kind}] {title} — {lesson}")
    return "\n".join(lines) + "\n"
