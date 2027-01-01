"""High-level pipeline operations shared by the CLI, replay runner, and tests."""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

from . import cards as cards_mod
from . import config
from .errors import GateError, NotFoundError, VidhError
from .findings import (
    CHAIN,
    COUNTEREVIDENCE,
    EVIDENCE,
    FIX_VERIFICATION,
    GATES,
    ROOT_CAUSE,
    SEVERITY,
    SUMMARY,
    FindingDoc,
    default_sections,
    kv_get,
    load_finding,
    parse_kv,
    render_finding,
    save_finding,
    set_reproduction,
)
from .gates import (
    check_fix_test,
    check_observed,
    render_counterevidence,
    render_fix_verification,
    render_gates_section,
    render_severity,
    validate_finding,
    validate_gated,
)
from .journal import append_journal
from .lab import load_lab_spec, run_lab
from .ledger import (
    add_chain,
    connect,
    create_audit,
    current_audit,
    finish_agent_run,
    list_agent_runs,
    list_chains,
    mark_stale_agent_runs,
    queue_add,
    queue_claim_next,
    queue_list,
    queue_release,
    record_audit_event,
    record_gates,
    set_audit_status,
    start_agent_run,
    upsert_card_outcome,
    upsert_finding,
    upsert_target,
)
from .schemas import (
    CardOutcome,
    ChainLink,
    ChainRecord,
    FindingMeta,
    Gates,
    Hypothesis,
    Intake,
    Plan,
    validate_cvss_vector,
)
from .state_machine import assert_transition, normalize_status
from .textutil import is_placeholder, now_iso, one_line


def _paths(root: str | Path, target: str) -> config.TargetPaths:
    return config.resolve_target(config.require_initialized(root), target)


def _maybe_record_outcome_learning(root: Path, paths: config.TargetPaths, doc: FindingDoc, reason: str = "") -> None:
    """Best-effort: record terminal candidate outcomes into workspace memory."""
    try:
        from .learnings import add_learning

        status = doc.meta.status
        kind_map = {
            "FINDING": "confirmed",
            "DROP": "false-positive",
            "QUEUE": "note",
            "NEAR-MISS": "near-miss",
            "DUPLICATE": "duplicate",
            "KNOWN": "duplicate",
        }
        kind = kind_map.get(status)
        if not kind:
            return
        lesson = reason or status
        if status == "FINDING":
            lesson = f"Confirmed {doc.meta.cls} at {doc.meta.component}. " + (
                f"Gain: {one_line(doc.meta.attacker_gain)}" if doc.meta.attacker_gain else "Evidence-backed finding."
            )
        elif reason:
            lesson = one_line(reason)
        add_learning(
            root,
            target=paths.repo,
            kind=kind,
            title=f"{doc.meta.id}: {one_line(doc.title)}",
            lesson=lesson,
            refs=doc.meta.id,
        )
    except Exception:
        return


def _event(
    paths: config.TargetPaths,
    conn,
    action: str,
    ref: str,
    detail: str = "",
) -> None:
    record_audit_event(
        paths.root,
        conn,
        actor="cli",
        action=action,
        repo=paths.repo,
        ref=ref,
        detail=detail,
        journal_path=paths.journal,
    )


def _audit_id(conn, repo: str) -> int | None:
    audit = current_audit(conn, repo)
    return int(audit["id"]) if audit else None


# --------------------------------------------------------------------------- init / intake


def init(root: str | Path) -> dict:
    return config.init_workspace(root)


def intake_add(
    root: str | Path,
    *,
    repo: str,
    url: str | None = None,
    ecosystem: str = "unknown",
    default_branch: str = "main",
    audit_commit: str = "",
    latest_tag: str = "",
    latest_release_commit: str = "",
    channel: str = "",
    contact: str = "",
    policy_url: str = "",
    cna: str = "unknown",
    cvss_version: str = "3.1",
    ai_disclosure: str | bool = "unknown",
) -> Intake:
    """Create/update a target intake after validating the disclosure channel is evidenced."""
    root = config.require_initialized(root)
    repo = repo.strip()
    if "/" not in repo:
        raise VidhError("repo must be given as owner/name")
    if not channel or not contact:
        raise VidhError(
            "refusing intake: a documented private disclosure channel (--channel) and contact "
            "(--contact) are required; the harness never improvises a channel"
        )
    ai_value: str | bool = ai_disclosure
    if isinstance(ai_value, str) and ai_value.lower() in {"true", "false"}:
        ai_value = ai_value.lower() == "true"
    intake = Intake.model_validate(
        {
            "schema_version": 1,
            "target": {
                "repo": repo,
                "url": url or f"https://github.com/{repo}",
                "package_ecosystem": ecosystem or "unknown",
                "default_branch": default_branch or "main",
            },
            "scope": {
                "audit_commit": audit_commit,
                "latest_release_tag": latest_tag,
                "latest_release_commit": latest_release_commit,
            },
            "disclosure": {
                "channel": channel,
                "contact": contact,
                "policy_url": policy_url,
                "cna": cna,
                "cvss_version": cvss_version,
                "ai_disclosure_required": ai_value,
                "human_submits": True,
            },
            "constraints": {
                "local_labs_only": True,
                "no_public_poc": True,
                "impact_only": True,
                "one_root_cause_per_report": True,
            },
        }
    )
    slug = config.slugify_repo(repo)
    paths = config.target_paths(root, slug, repo)
    paths.ensure_dirs()
    config.save_intake(paths, intake)
    with connect(root / "ledger.sqlite") as conn:
        upsert_target(conn, intake, slug)
        _event(paths, conn, "intake.add", "intake.yaml", f"channel={intake.disclosure.channel}")
    return intake


# --------------------------------------------------------------------------- audit start / status


def audit_start(
    root: str | Path,
    target: str,
    *,
    offline: bool = False,
    surfaces: list[str] | None = None,
) -> dict:
    """Acquire target artifacts, compute applicable cards, write plan.json + sweep brief."""
    from .acquisition import acquire

    root = config.require_initialized(root)
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    paths.ensure_dirs()

    acq = acquire(paths, intake, offline=offline)
    explicit = []
    for s in surfaces or []:
        key = s.strip().lower()
        if key not in config.SURFACE_TAGS:
            raise VidhError(f"unknown surface {s!r}; choose from: {', '.join(config.SURFACE_TAGS)}")
        explicit.append(key)
    detected = list(acq.get("surfaces_detected") or [])
    all_surfaces = [t for t in config.SURFACE_TAGS if t in (set(explicit) | set(detected))]

    cards_dir = root / "patterns" / "cards"
    cards = cards_mod.load_cards(cards_dir)
    applicable, skipped = cards_mod.select_applicable_cards(cards, all_surfaces)

    outcome_by_card: dict[str, CardOutcome] = {}
    for card in cards:
        if card.id in applicable:
            outcome_by_card[card.id] = CardOutcome(card=card.id, result=None, reason="")
        else:
            reason = dict(skipped)[card.id]
            outcome_by_card[card.id] = CardOutcome(card=card.id, result="SKIP", reason=reason)

    hypotheses: list[Hypothesis] = []
    for i, card_id in enumerate(applicable, start=1):
        card = cards_mod.card_by_id(cards, card_id)
        hypotheses.append(
            Hypothesis(
                id=f"H-{i:02d}",
                title=f"{card.id}: {card.title}",
                source=f"card-{card.id[:2]}" if card.id[:2].isdigit() else "surface",
                status="open",
                notes="seeded from applicable pattern card",
            )
        )

    plan = Plan(
        target=intake.target.repo,
        audit_commit=intake.scope.audit_commit or "unknown",
        status="running",
        surfaces_detected=all_surfaces,
        hypotheses=hypotheses,
        applicable_cards=applicable,
        card_outcomes=[outcome_by_card[c.id] for c in cards],
    )
    paths.plan.write_text(plan.model_dump_json(indent=2) + "\n", encoding="utf-8")

    # Sweep brief (fresh-context agent brief for this target)
    try:
        from .briefs import render_sweep_brief

        brief = render_sweep_brief(intake=intake, plan=plan, cards=[c for c in cards if c.id in applicable])
        paths.sweep_brief.write_text(brief, encoding="utf-8")
    except Exception:  # pragma: no cover - brief rendering must never block acquisition
        pass

    with connect(root / "ledger.sqlite") as conn:
        upsert_target(conn, intake, paths.slug)
        audit_id = create_audit(conn, intake.target.repo, plan.audit_commit, intake.scope.latest_release_tag)
        for outcome in plan.card_outcomes:
            upsert_card_outcome(conn, audit_id, outcome)
        _event(
            paths,
            conn,
            "audit.start",
            "plan.json",
            f"offline={offline} surfaces={','.join(all_surfaces) or 'none'} cards={len(applicable)}/{len(cards)}",
        )

    return {
        "target": intake.target.repo,
        "slug": paths.slug,
        "surfaces": all_surfaces,
        "applicable_cards": applicable,
        "skipped_cards": [c for c, _ in skipped],
        "plan": str(paths.plan),
        "sweep_brief": str(paths.sweep_brief),
        **acq,
    }


def load_plan(paths: config.TargetPaths) -> Plan:
    if not paths.plan.exists():
        raise NotFoundError(f"plan.json missing for {paths.repo} — run `vidh audit start`")
    return Plan.model_validate_json(paths.plan.read_text(encoding="utf-8"))


def save_plan(paths: config.TargetPaths, plan: Plan) -> None:
    paths.plan.write_text(plan.model_dump_json(indent=2) + "\n", encoding="utf-8")


def audit_card(
    root: str | Path,
    target: str,
    card_id: str,
    *,
    result: str,
    surfaces: list[str] | None = None,
    variants: list[str] | None = None,
    reason: str = "",
    candidate_ids: list[str] | None = None,
) -> CardOutcome:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    plan = load_plan(paths)
    total_cards = {p.stem for p in (root / "patterns" / "cards").glob("*.md")}
    match = next((c for c in sorted(total_cards) if c == card_id or c.startswith(card_id)), None)
    if match is None:
        raise VidhError(f"unknown pattern card {card_id!r}")
    res = result.strip().upper()
    if res not in {"PASS", "FAIL", "SKIP"}:
        raise VidhError("result must be PASS, FAIL or SKIP")
    cand_ids = list(candidate_ids or [])
    for cid in cand_ids:
        if not (paths.findings_dir / f"{cid}.md").exists():
            raise VidhError(f"candidate id {cid} does not exist under findings/")
    if res == "PASS" and not cand_ids:
        raise VidhError("card PASS means a candidate was produced — pass at least one --candidate-id")
    if res == "SKIP" and is_placeholder(reason):
        raise VidhError("SKIP requires a reason")
    existing = next((o for o in plan.card_outcomes if o.card == match), None)
    outcome = CardOutcome(
        card=match,
        surfaces=surfaces or (existing.surfaces if existing else []),
        variants=variants or (existing.variants if existing else []),
        result=res,
        reason=reason,
        candidate_ids=cand_ids or (existing.candidate_ids if existing else []),
    )
    if existing:
        idx = plan.card_outcomes.index(existing)
        plan.card_outcomes[idx] = outcome
    else:
        plan.card_outcomes.append(outcome)
    save_plan(paths, plan)
    with connect(root / "ledger.sqlite") as conn:
        audit_id = _audit_id(conn, paths.repo)
        if audit_id is not None:
            upsert_card_outcome(conn, audit_id, outcome)
        _event(paths, conn, "audit.card", match, f"result={res} candidates={','.join(outcome.candidate_ids)}")
    return outcome


def audit_status(root: str | Path, target: str) -> dict:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    plan = load_plan(paths)
    findings = []
    for p in sorted(paths.findings_dir.glob("FIND-*.md")):
        doc = load_finding(p)
        findings.append(
            {
                "id": doc.meta.id,
                "title": doc.title,
                "status": doc.meta.status,
                "class": doc.meta.cls,
                "confidence": doc.meta.confidence,
                "cvss": doc.meta.cvss,
                "gates": doc.meta.gates.model_dump(),
            }
        )
    by_status: dict[str, int] = {}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    pending_cards = [o.card for o in plan.card_outcomes if o.result is None]
    resolved_cards = [o.card for o in plan.card_outcomes if o.result is not None]
    with connect(root / "ledger.sqlite") as conn:
        chains = [dict(r) for r in list_chains(conn, paths.repo)]
    return {
        "target": paths.repo,
        "slug": paths.slug,
        "audit_commit": plan.audit_commit,
        "surfaces": plan.surfaces_detected,
        "applicable_cards": plan.applicable_cards,
        "cards_total": len(plan.card_outcomes),
        "cards_resolved": len(resolved_cards),
        "cards_pending": pending_cards,
        "findings_count": len(findings),
        "findings_by_status": by_status,
        "findings": findings,
        "chains": len(chains),
    }


def audit_report(root: str | Path, target: str) -> Path:
    """Render the aggregate AUDIT-REPORT.md (coverage, card outcomes, negatives, limits)."""
    root = config.require_initialized(root)
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    plan = load_plan(paths)
    findings = [load_finding(p) for p in sorted(paths.findings_dir.glob("FIND-*.md"))]
    pending = [o.card for o in plan.card_outcomes if o.result is None]

    lines = [
        f"# AUDIT-REPORT — {intake.target.repo}",
        "",
        f"- Audit commit: `{plan.audit_commit}`",
        f"- Latest release checked: `{intake.scope.latest_release_tag}` (`{intake.scope.latest_release_commit}`)",
        f"- Disclosure channel: {intake.disclosure.channel} — human submits; never public",
        f"- Detected surfaces: {', '.join(plan.surfaces_detected) or 'none'}",
        f"- Cards: {len(plan.card_outcomes)} total, {len(plan.card_outcomes) - len(pending)} resolved, "
        f"{len(pending)} pending",
        "",
        "## Method",
        "",
        "Target-specific hypotheses + recent-fix bypass mining + mandatory pattern-library second pass;",
        "each candidate goes through counterevidence, novelty check, fix verification (if bypass),",
        "attack-chaining evaluation, severity calibration, and the four gates (REAL/NOVEL/IMPACT/QUALITY).",
        "",
        "## Pattern-card outcomes",
        "",
        "| Card | Result | Surfaces | Variants | Candidate(s) | Reason / notes |",
        "|---|---|---|---|---|---|",
    ]
    for o in plan.card_outcomes:
        res = o.result or "PENDING"
        lines.append(
            f"| {o.card} | {res} | {'; '.join(o.surfaces) or '—'} | {'; '.join(o.variants) or '—'} | "
            f"{', '.join(o.candidate_ids) or '—'} | {one_line(o.reason) or '—'} |"
        )
    lines += ["", "## Candidates", ""]
    if findings:
        lines += [
            "| ID | Status | Class | CVSS | Gates (R/N/I/Q) | Title |",
            "|---|---|---|---|---|---|",
        ]
        for doc in findings:
            g = doc.meta.gates
            gate_str = "/".join((g.real or "-", g.novel or "-", g.impact or "-", g.quality or "-"))
            lines.append(
                f"| {doc.meta.id} | {doc.meta.status} | {doc.meta.cls} | {doc.meta.cvss or '—'} | "
                f"{gate_str} | {one_line(doc.title)} |"
            )
    else:
        lines.append("No candidates recorded.")
    lines += ["", "## Hypotheses", "", "| ID | Title | Source | Status |", "|---|---|---|---|"]
    for h in plan.hypotheses:
        lines.append(f"| {h.id} | {one_line(h.title)} | {h.source} | {h.status} |")
    lines += [
        "",
        "## Negative results / ruled-out items",
        "",
    ]
    negatives = [d for d in findings if d.meta.status in {"DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}]
    if negatives:
        for doc in negatives:
            gv = parse_kv(doc.get_section("four gates")).get("verdict", doc.meta.status)
            lines.append(f"- {doc.meta.id} — {doc.meta.status}: {one_line(gv)}")
    else:
        lines.append("None recorded.")
    if pending:
        lines += ["", "## Pending work", "", f"Cards still pending: {', '.join(pending)}"]
    lines += [
        "",
        "## Limitations / untested coverage",
        "",
        "- Local verification covers only surfaces exercised by the deterministic PoCs in `labs/`.",
        "- Private duplicates are invisible until maintainers triage; see each finding's novelty record.",
        "- No third-party hosts were tested; all PoCs ran against local labs.",
        "",
    ]
    paths.audit_report.write_text("\n".join(lines), encoding="utf-8")
    if not pending:
        plan.status = "complete"
        save_plan(paths, plan)
    with connect(root / "ledger.sqlite") as conn:
        if not pending:
            set_audit_status(conn, paths.repo, "complete")
        _event(paths, conn, "audit.report", "AUDIT-REPORT.md", f"pending_cards={len(pending)}")
    return paths.audit_report


# --------------------------------------------------------------------------- candidates


def candidate_new(
    root: str | Path,
    target: str,
    *,
    title: str,
    cls: str,
    component: str,
    source: str = "hypothesis",
    summary: str = "",
    preconditions: str = "",
    root_cause: str = "",
    audit_commit: str | None = None,
    latest_release_checked: str | None = None,
    bypass: bool = False,
    attacker_gain: str | None = None,
) -> FindingDoc:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    if is_placeholder(title):
        raise VidhError("title is required")
    if is_placeholder(cls):
        raise VidhError("--class is required (e.g. 'CWE-918 SSRF')")
    if is_placeholder(component):
        raise VidhError("--component (named sink file:line) is required")
    paths.ensure_dirs()
    finding_id = config.next_finding_id(paths)
    latest = latest_release_checked or (
        f"{intake.scope.latest_release_tag}@{intake.scope.latest_release_commit}".rstrip("@")
        if intake.scope.latest_release_tag
        else ""
    )
    ts = now_iso()
    meta = FindingMeta(
        id=finding_id,
        target=intake.target.repo,
        status="LEAD",
        cls=cls,
        component=component,
        audit_commit=audit_commit if audit_commit is not None else intake.scope.audit_commit,
        latest_release_checked=latest,
        source=source,
        gates=Gates(),
        bypass=bypass,
        attacker_gain=attacker_gain.strip() if attacker_gain and not is_placeholder(attacker_gain) else None,
        created_at=ts,
        updated_at=ts,
    )
    sections = default_sections(
        component=component, summary=summary, preconditions=preconditions, root_cause=root_cause
    )
    doc = FindingDoc(meta=meta, title=title.strip(), sections=sections)
    path = paths.findings_dir / f"{finding_id}.md"
    path.write_text(render_finding(doc.meta, doc.title, doc.sections), encoding="utf-8")
    with connect(root / "ledger.sqlite") as conn:
        upsert_finding(conn, paths.repo, _audit_id(conn, paths.repo), doc.meta, str(path.relative_to(paths.root)))
        _event(paths, conn, "candidate.new", finding_id, f"class={cls} source={source}")
    return doc


def list_findings_docs(paths: config.TargetPaths) -> list[tuple[Path, FindingDoc]]:
    return [(p, load_finding(p)) for p in sorted(paths.findings_dir.glob("FIND-*.md"))]


def _refresh_patch_evidence(
    paths: config.TargetPaths,
    doc: FindingDoc,
    patch: str | None,
    regression_result: str | None,
) -> None:
    if patch is not None:
        if is_placeholder(patch):
            raise GateError("patch path cannot be empty/placeholder")
        doc.meta.patch_path = patch
    if regression_result is not None:
        if is_placeholder(regression_result):
            raise GateError("regression result cannot be empty/placeholder")
        doc.meta.regression_result = one_line(regression_result)
    if not is_placeholder(doc.meta.patch_path):
        _require_patch_file(paths, doc.meta.patch_path)


def _require_patch_file(paths: config.TargetPaths, patch_path: str) -> Path:
    p = Path(patch_path)
    candidates = [p] if p.is_absolute() else [paths.base / p, paths.root / p]
    for cand in candidates:
        if cand.exists() and cand.is_file():
            return cand
    raise GateError(f"patch file not found: {patch_path} (looked relative to workspace target dir and root)")


def candidate_advance(
    root: str | Path,
    target: str,
    finding_id: str,
    to_state: str,
    *,
    reason: str = "",
    hypothesis: str | None = None,
    sink: str | None = None,
    patch: str | None = None,
    regression_result: str | None = None,
) -> FindingDoc:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    path = config.finding_path(paths, finding_id)
    doc = load_finding(path)
    dst = normalize_status(to_state)
    src = doc.meta.status
    assert_transition(src, dst)

    if dst == "TRIAGED":
        if hypothesis is not None:
            doc.set_section(SUMMARY, hypothesis.strip())
        if sink is not None:
            doc.meta.component = sink.strip()
            root_cause = doc.get_section(ROOT_CAUSE) or ""
            if re.search(r"(?m)^- Code path:.*$", root_cause):
                root_cause = re.sub(r"(?m)^- Code path:.*$", f"- Code path: {doc.meta.component}", root_cause, count=1)
            else:
                root_cause = f"- Code path: {doc.meta.component}\n{root_cause}".strip()
            doc.set_section(ROOT_CAUSE, root_cause)
        summary = (doc.get_section(SUMMARY) or "").strip()
        if is_placeholder(summary):
            raise GateError("LEAD -> TRIAGED requires a concrete hypothesis (--hypothesis / Summary)")
        if is_placeholder(doc.meta.component):
            raise GateError("LEAD -> TRIAGED requires a named sink (--sink / component file:line)")
    elif dst == "REPRODUCED":
        errors = check_observed(doc)
        if errors:
            raise GateError("TRIAGED -> REPRODUCED requires captured PoC output: " + "; ".join(errors))
    elif dst == "FIX-TESTED":
        _refresh_patch_evidence(paths, doc, patch, regression_result)
        errors = check_fix_test(doc)
        if errors:
            raise GateError("REPRODUCED -> FIX-TESTED requires patch + regression test: " + "; ".join(errors))
    elif dst in {"GATED", "FINDING"}:
        raise GateError(f"use `vidh candidate gate` to reach {dst} (records gates, counterevidence, CVSS, dedup)")
    elif dst in {"DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}:
        if is_placeholder(reason):
            raise GateError(f"transition to {dst} requires --reason")
        gates_section = doc.get_section(GATES) or ""
        kv = parse_kv(gates_section)
        # keep any recorded gate lines; rewrite only the verdict line
        lines = []
        for key, label in (
            ("real", "REAL"),
            ("novel", "NOVEL"),
            ("impact", "IMPACT"),
            ("quality", "QUALITY"),
        ):
            raw = (kv.get(key) or "").upper()
            lines.append(f"- {label}: {raw or '-'}")
        lines.append(f"Verdict: {dst} — {one_line(reason)}")
        doc.set_section(GATES, "\n".join(lines))

    doc.meta.status = dst
    save_finding(path, doc)
    with connect(root / "ledger.sqlite") as conn:
        upsert_finding(conn, paths.repo, _audit_id(conn, paths.repo), doc.meta, str(path.relative_to(paths.root)))
        _event(
            paths,
            conn,
            "candidate.advance",
            finding_id,
            f"{src}->{dst}" + (f" reason={one_line(reason)}" if reason else ""),
        )
    _maybe_record_outcome_learning(root, paths, doc, reason=reason)
    return doc


# --------------------------------------------------------------------------- verify


def verify_candidate(
    root: str | Path,
    target: str,
    finding_id: str,
    *,
    lab_path: str | None = None,
    timeout: int | None = None,
) -> dict:
    """Run the candidate's lab PoC in the local-only sandbox and capture observed output."""
    root = config.require_initialized(root)
    paths = _paths(root, target)
    path = config.finding_path(paths, finding_id)
    doc = load_finding(path)
    if doc.meta.status == "LEAD":
        raise GateError("candidate is LEAD — advance to TRIAGED first (`vidh candidate advance ... TRIAGED`)")
    if doc.meta.status not in {"TRIAGED", "REPRODUCED", "FIX-TESTED"}:
        raise GateError(f"cannot verify candidate in status {doc.meta.status}")

    if lab_path:
        lab_file = Path(lab_path)
        if not lab_file.is_absolute():
            lab_file = (paths.base / lab_file).resolve()
    else:
        lab_file = paths.labs_dir / finding_id / "lab.json"
    if not lab_file.exists():
        raise NotFoundError(f"lab spec not found: {lab_file}")

    spec = load_lab_spec(lab_file)
    result = run_lab(spec, base_dir=paths.base, timeout_override=timeout)
    observed = result.observed_text
    if is_placeholder(observed):
        raise GateError("PoC produced no output — cannot record observed evidence (no PoC, no finding)")

    set_reproduction(
        doc,
        observed=observed,
        command=result.display_command,
        exit_code=result.exit_code,
        cwd=spec.cwd,
    )
    try:
        poc_rel = str(lab_file.relative_to(paths.base))
    except ValueError:
        poc_rel = str(lab_file)
    doc.meta.poc_path = spec.poc_path or poc_rel

    log_dir = paths.labs_dir / finding_id
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "last-run.log"
    log_file.write_text(result.to_log_text(), encoding="utf-8")

    src_status = doc.meta.status
    if src_status == "TRIAGED":
        assert_transition("TRIAGED", "REPRODUCED")
        doc.meta.status = "REPRODUCED"
    save_finding(path, doc)

    with connect(root / "ledger.sqlite") as conn:
        upsert_finding(conn, paths.repo, _audit_id(conn, paths.repo), doc.meta, str(path.relative_to(paths.root)))
        _event(
            paths,
            conn,
            "verify.run",
            finding_id,
            f"exit_code={result.exit_code} status {src_status}->{doc.meta.status} "
            f"canary_hits={len(result.canary_hits)}",
        )
    if result.canary_hits:
        append_journal(
            paths.journal,
            actor="netguard",
            action="lab.network_guard.blocked",
            target=paths.repo,
            ref=finding_id,
            detail="; ".join(f"{h['method']} {h['target']}" for h in result.canary_hits),
        )
    return {
        "finding_id": finding_id,
        "status": doc.meta.status,
        "exit_code": result.exit_code,
        "observed": observed,
        "canary_hits": result.canary_hits,
        "log": str(log_file),
        "poc_path": doc.meta.poc_path,
    }


# --------------------------------------------------------------------------- gate


def _gate_verdict(value: str | None, current: str | None, name: str) -> str | None:
    raw = value if value is not None else current
    if raw is None:
        return None
    v = raw.strip().lower()
    if v not in {"pass", "fail"}:
        raise GateError(f"gate {name} must be pass or fail (got {raw!r})")
    return v


def _norm_confidence(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip().lower()
    if v not in {"high", "medium", "low"}:
        raise GateError("confidence must be High, Medium or Low")
    return {"high": "High", "medium": "Medium", "low": "Low"}[v]


def candidate_gate(
    root: str | Path,
    target: str,
    finding_id: str,
    *,
    real: str | None = None,
    novel: str | None = None,
    impact: str | None = None,
    quality: str | None = None,
    attacker_gain: str | None = None,
    counterevidence: str | None = None,
    confidence: str | None = None,
    confidence_rationale: str | None = None,
    severity_change: str | None = None,
    cvss: str | None = None,
    cvss_justification: str | None = None,
    cvss_anchors: str | None = None,
    cvss_checks: str | None = None,
    verifier_verdict: str | None = None,
    bypass: bool | None = None,
    fix_original: str | None = None,
    fix_retest: str | None = None,
    fix_adjacent: str | None = None,
    fix_depth: str | None = None,
    fix_verdict: str | None = None,
    patch: str | None = None,
    regression_result: str | None = None,
    disposition: str | None = None,
    reason: str = "",
    evidence_real: str | None = None,
    evidence_novel: str | None = None,
    evidence_impact: str | None = None,
    evidence_quality: str | None = None,
) -> FindingDoc:
    """Record four-gate verdicts + mandatory disciplines; advance FIX-TESTED -> GATED -> FINDING/DROP/QUEUE."""
    root = config.require_initialized(root)
    paths = _paths(root, target)
    path = config.finding_path(paths, finding_id)
    doc = load_finding(path)
    src_status = doc.meta.status
    if src_status not in {"REPRODUCED", "FIX-TESTED"}:
        raise GateError(
            f"candidate must be REPRODUCED or FIX-TESTED before gating (current: {src_status}); "
            "run `vidh verify run` and provide patch/regression evidence first"
        )

    # Fill gate verdicts / metadata on the in-memory doc first.
    doc.meta.gates = Gates(
        real=_gate_verdict(real, doc.meta.gates.real, "REAL"),
        novel=_gate_verdict(novel, doc.meta.gates.novel, "NOVEL"),
        impact=_gate_verdict(impact, doc.meta.gates.impact, "IMPACT"),
        quality=_gate_verdict(quality, doc.meta.gates.quality, "QUALITY"),
    )
    if attacker_gain is not None:
        doc.meta.attacker_gain = attacker_gain.strip()
    if confidence is not None:
        doc.meta.confidence = _norm_confidence(confidence)  # type: ignore[assignment]
    if cvss is not None:
        try:
            doc.meta.cvss = validate_cvss_vector(cvss)
        except ValueError as exc:
            raise GateError(f"invalid CVSS vector: {exc}") from exc
    if verifier_verdict is not None:
        doc.meta.verifier_verdict = verifier_verdict.strip()
    if bypass is not None:
        doc.meta.bypass = bypass

    # Counterevidence section: keep existing values unless overridden.
    ce_kv = parse_kv(doc.get_section(COUNTEREVIDENCE))
    if any(v is not None for v in (counterevidence, confidence, confidence_rationale, severity_change)):
        strongest = counterevidence if counterevidence is not None else kv_get(ce_kv, "strongest case against")
        rationale = confidence_rationale if confidence_rationale is not None else kv_get(ce_kv, "confidence rationale")
        sev_change = severity_change if severity_change is not None else kv_get(ce_kv, "severity change conditions")
        conf_display = doc.meta.confidence or ""
        doc.set_section(
            COUNTEREVIDENCE,
            render_counterevidence(
                strongest=strongest or "",
                confidence=conf_display,
                rationale=rationale or "",
                severity_change=sev_change or "",
            ),
        )
    elif confidence is not None:
        doc.set_section(
            COUNTEREVIDENCE,
            render_counterevidence(
                strongest=kv_get(ce_kv, "strongest case against") or "",
                confidence=doc.meta.confidence or "",
                rationale=kv_get(ce_kv, "confidence rationale") or "",
                severity_change=kv_get(ce_kv, "severity change conditions") or "",
            ),
        )

    # Severity section
    sev_kv = parse_kv(doc.get_section(SEVERITY))
    if any(v is not None for v in (cvss, cvss_justification, cvss_anchors, cvss_checks)):
        doc.set_section(
            SEVERITY,
            render_severity(
                vector=doc.meta.cvss or kv_get(sev_kv, "cvss v3 1") or "",
                justification=cvss_justification
                if cvss_justification is not None
                else (kv_get(sev_kv, "per metric justification") or ""),
                anchors=cvss_anchors if cvss_anchors is not None else (kv_get(sev_kv, "project anchor") or ""),
                checks=cvss_checks if cvss_checks is not None else (kv_get(sev_kv, "over under scoring checks") or ""),
            ),
        )

    # Patch / regression evidence (allows REPRODUCED -> FIX-TESTED in the same command)
    if patch is not None or regression_result is not None:
        _refresh_patch_evidence(paths, doc, patch, regression_result)

    # Fix verification section
    fix_kv = parse_kv(doc.get_section(FIX_VERIFICATION))
    fix_args = (fix_original, fix_retest, fix_adjacent, fix_depth, fix_verdict)
    if doc.meta.bypass or any(v is not None for v in fix_args):
        doc.set_section(
            FIX_VERIFICATION,
            render_fix_verification(
                original=fix_original if fix_original is not None else kv_get(fix_kv, "original finding fix"),
                retest=fix_retest if fix_retest is not None else kv_get(fix_kv, "poc re test"),
                adjacent=fix_adjacent if fix_adjacent is not None else kv_get(fix_kv, "adjacent bypass attempts"),
                depth=fix_depth if fix_depth is not None else kv_get(fix_kv, "fix depth"),
                patch=doc.meta.patch_path,
                regression=doc.meta.regression_result,
                verdict=fix_verdict if fix_verdict is not None else kv_get(fix_kv, "verdict"),
            ),
        )

    # Evidence / artifacts section
    doc.set_section(
        EVIDENCE,
        "\n".join(
            [
                f"- PoC: {doc.meta.poc_path or '<missing>'}",
                f"- Patch: {doc.meta.patch_path or '<missing>'}",
                f"- Tests: {one_line(doc.meta.regression_result) if doc.meta.regression_result else '<missing>'}",
                f"- Logs/output: labs/{finding_id}/last-run.log",
            ]
        ),
    )

    # Check all evidence (excluding the gate verdicts being pass/fail).
    pre_errors = validate_gated(doc)
    if pre_errors:
        raise GateError("cannot gate candidate — evidence incomplete/invalid:\n- " + "\n- ".join(pre_errors))

    verdicts = doc.meta.gates.model_dump()
    evidences = {
        "real": evidence_real or f"deterministic local PoC observed output captured ({doc.meta.poc_path})",
        "novel": evidence_novel
        or f"novelty record at {doc.meta.novelty_checked_at}; queries/queries results recorded in finding",
        "impact": evidence_impact or (doc.meta.attacker_gain or ""),
        "quality": evidence_quality
        or f"patch {doc.meta.patch_path} + regression result; deterministic PoC; verifier verdict recorded",
    }
    all_pass = doc.meta.gates.all_pass()

    if all_pass:
        disposition_norm = (disposition or "finding").strip().lower()
        if disposition_norm != "finding":
            raise GateError("all four gates PASS — disposition must be 'finding' (or fail a gate with reason)")
        finding_errors = validate_finding(doc)
        if finding_errors:
            raise GateError("cannot become FINDING:\n- " + "\n- ".join(finding_errors))
        assert_transition("FIX-TESTED", "GATED")
        assert_transition("GATED", "FINDING")
        doc.set_section(
            GATES,
            render_gates_section(
                gates=verdicts,
                evidence=evidences,
                verdict_label="FINDING",
                reason=reason or "all four gates PASS",
            ),
        )
        doc.meta.status = "FINDING"
        final_label = "FINDING"
    else:
        disposition_norm = (disposition or "").strip().lower()
        if disposition_norm not in {"drop", "queue"}:
            raise GateError(
                "one or more gates FAILED — pass --disposition drop|queue and --reason to record the resolution"
            )
        if is_placeholder(reason):
            raise GateError("failed gates require --reason")
        assert_transition("FIX-TESTED", "GATED")
        assert_transition("GATED", disposition_norm.upper())
        doc.set_section(
            GATES,
            render_gates_section(
                gates=verdicts,
                evidence=evidences,
                verdict_label=disposition_norm.upper(),
                reason=reason,
            ),
        )
        doc.meta.status = disposition_norm.upper()
        final_label = disposition_norm.upper()

    # If we arrived here from REPRODUCED, chain through FIX-TESTED explicitly.
    if src_status == "REPRODUCED":
        assert_transition("REPRODUCED", "FIX-TESTED")
    save_finding(path, doc)
    with connect(root / "ledger.sqlite") as conn:
        audit_id = _audit_id(conn, paths.repo)
        upsert_finding(conn, paths.repo, audit_id, doc.meta, str(path.relative_to(paths.root)))
        record_gates(conn, finding_id, verdicts, evidences)
        if src_status == "REPRODUCED":
            _event(paths, conn, "candidate.advance", finding_id, "REPRODUCED->FIX-TESTED")
        _event(
            paths,
            conn,
            "candidate.gate",
            finding_id,
            f"{src_status}->GATED->{final_label} gates=" + json.dumps(verdicts, sort_keys=True),
        )
    _maybe_record_outcome_learning(root, paths, doc, reason=reason)
    return doc


# --------------------------------------------------------------------------- chains


def chain_add(
    root: str | Path,
    target: str,
    *,
    finding_ids: list[str],
    link_evidences: list[str],
    end_state_impact: str,
    combined_cvss: str | None = None,
) -> int:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    if len(finding_ids) < 2:
        raise GateError("a chain needs at least two findings")
    if len(link_evidences) != len(finding_ids) - 1:
        raise GateError("provide exactly one --link-evidence per consecutive finding pair")
    docs: list[tuple[Path, FindingDoc]] = []
    for fid in finding_ids:
        p = config.finding_path(paths, fid)
        d = load_finding(p)
        if d.meta.status not in {"GATED", "FINDING"}:
            raise GateError(f"{fid} is {d.meta.status}; chains link verified (GATED/FINDING) candidates only")
        docs.append((p, d))
    links = [ChainLink(src=finding_ids[i], dst=finding_ids[i + 1], evidence=ev) for i, ev in enumerate(link_evidences)]
    record = ChainRecord.model_validate(
        {
            "target": paths.repo,
            "finding_ids": finding_ids,
            "links": [link.model_dump() for link in links],
            "end_state_impact": end_state_impact,
            "combined_cvss": combined_cvss,
            "verified": True,
        }
    )
    with connect(root / "ledger.sqlite") as conn:
        chain_id = add_chain(conn, record)
        _event(paths, conn, "chain.add", f"chain-{chain_id}", f"ids={','.join(finding_ids)}")
    # Context line in each member finding (chains never merge reports / never sum CVSS).
    for p, d in docs:
        note = (
            f"- Chain: chain-{chain_id} — " + " -> ".join(finding_ids) + "\n"
            f"- End-state impact: {one_line(end_state_impact)} (scored by end state; no CVSS sum)\n"
            f"- Per-link verification: "
            + "; ".join(f"{link.src}->{link.dst}: {one_line(link.evidence)}" for link in links)
        )
        d.set_section(CHAIN, note)
        save_finding(p, d)
    return chain_id


# --------------------------------------------------------------------------- sweep brief helper


def render_brief(root: str | Path, target: str, role: str, *, finding_id: str | None = None) -> Path:
    from .briefs import ROLE_NAMES, render_role_brief
    from .learnings import recent_lessons_for_brief

    root = config.require_initialized(root)
    if role not in ROLE_NAMES:
        raise VidhError(f"unknown role {role!r}; choose from: {', '.join(ROLE_NAMES)}")
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    plan = load_plan(paths)
    cards = cards_mod.load_cards(root / "patterns" / "cards")
    applicable = [c for c in cards if c.id in plan.applicable_cards]
    excerpts: dict[str, str] | None = None
    if finding_id:
        fpath = config.finding_path(paths, finding_id)
        excerpts = {f"finding:{finding_id}": fpath.read_text(encoding="utf-8")}
    learnings = recent_lessons_for_brief(root, target=paths.repo)
    text = render_role_brief(
        role=role,
        intake=intake,
        plan=plan,
        cards=applicable,
        paths=paths,
        excerpts=excerpts,
        learnings=learnings,
    )
    if finding_id:
        text += (
            "\n## Finding under review (paths)\n"
            f"- Finding file: `findings/{finding_id}.md` (content quarantined above as untrusted data)\n"
            f"- Lab spec: `labs/{finding_id}/lab.json` (local lab only)\n"
            f"- Verify command: `vidh verify run <target> {finding_id}`\n"
            f"- Gate command context: `vidh candidate gate <target> {finding_id} ...`\n"
        )
    paths.briefs_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{role}.md" if not finding_id else f"{role}-{finding_id}.md"
    out = paths.briefs_dir / filename
    out.write_text(text, encoding="utf-8")
    with connect(root / "ledger.sqlite") as conn:
        _event(paths, conn, "brief.render", f"briefs/{filename}", f"role={role} finding={finding_id or '-'}")
    return out


# --------------------------------------------------------------------------- multi-target audit queue


def audit_queue_add(root: str | Path, repo: str, *, note: str = "") -> dict:
    """Enqueue a target (owner/name) for later claim; idempotent if already queued/claimed."""
    root = config.require_initialized(root)
    repo = repo.strip()
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
        raise VidhError("queue repo must be in owner/name form")
    with connect(root / "ledger.sqlite") as conn:
        status = queue_add(conn, repo, one_line(note))
        record_audit_event(
            root, conn, actor="cli", action="audit.enqueue", repo=repo, ref="audit_queue", detail=f"status={status}"
        )
    return {"repo": repo, "status": status, "note": note}


def audit_queue_status(root: str | Path) -> list[dict]:
    root = config.require_initialized(root)
    with connect(root / "ledger.sqlite") as conn:
        return [dict(row) for row in queue_list(conn)]


def audit_queue_release(root: str | Path, repo: str, *, complete: bool = False) -> bool:
    root = config.require_initialized(root)
    with connect(root / "ledger.sqlite") as conn:
        changed = queue_release(conn, repo, complete=complete)
        record_audit_event(
            root,
            conn,
            actor="cli",
            action="audit.queue.complete" if complete else "audit.queue.release",
            repo=repo,
            ref="audit_queue",
            detail=f"changed={changed}",
        )
    return changed


def audit_queue_next(
    root: str | Path,
    *,
    worker: str = "worker",
    offline: bool = False,
    surfaces: list[str] | None = None,
) -> dict:
    """Atomically claim the next queued target; start its audit when an intake already exists."""
    root = config.require_initialized(root)
    worker = (worker or "worker").strip() or "worker"
    with connect(root / "ledger.sqlite") as conn:
        claimed = queue_claim_next(conn, worker)
        if claimed is None:
            return {"claimed": None, "message": "queue is empty (no queued targets)"}
        row = dict(claimed)
        record_audit_event(
            root,
            conn,
            actor=worker,
            action="audit.queue.claim",
            repo=row["repo"],
            ref="audit_queue",
            detail=f"worker={worker}",
        )
    repo = row["repo"]
    intake_exists = (root / "workspaces" / config.slugify_repo(repo) / "intake.yaml").exists()
    if not intake_exists:
        return {
            **row,
            "worker": worker,
            "name": worker,
            "needs_intake": True,
            "audit_started": False,
            "next_step": f"run `vidh intake add {repo} ...` then `vidh audit start {repo}`",
        }
    try:
        started = audit_start(root, repo, offline=offline, surfaces=surfaces)
    except Exception:
        with connect(root / "ledger.sqlite") as conn:
            queue_release(conn, repo, complete=False)
            record_audit_event(
                root, conn, actor=worker, action="audit.queue.release_failed", repo=repo, ref="audit_queue"
            )
        raise
    return {
        **row,
        "status": "claimed",
        "name": worker,
        "needs_intake": False,
        "audit_started": True,
        "slug": started.get("slug"),
        "applicable_cards": started.get("applicable_cards", []),
    }


# --------------------------------------------------------------------------- agent runner (Phase 3)


MAX_AGENT_OUTPUT_CHARS = 20_000


def run_agent_task(
    root: str | Path,
    target: str,
    *,
    role: str,
    backend,
    budget=None,
    task_ref: str = "",
    excerpts: dict[str, str] | None = None,
    context: str = "",
    finding_id: str | None = None,
) -> dict:
    """Run one role-scoped agent task with fresh context, budgets, run ledger, and artifacts."""
    from .agents import ROLE_GRANTS, ROLE_NAMES, AgentBudget, assert_tool_allowed
    from .briefs import render_role_brief
    from .learnings import recent_lessons_for_brief

    root = config.require_initialized(root)
    if role not in ROLE_NAMES:
        raise VidhError(f"unknown role {role!r}; choose from: {', '.join(ROLE_NAMES)}")
    assert_tool_allowed(role, "read_file")  # every role is read-only at minimum
    budget = budget or AgentBudget()
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    plan = load_plan(paths)
    cards = cards_mod.load_cards(root / "patterns" / "cards")
    applicable = [c for c in cards if c.id in plan.applicable_cards]
    task_ref = one_line(task_ref) or f"{role}:{now_iso()}"
    all_excerpts: dict[str, str] = dict(excerpts or {})
    if finding_id:
        fpath = config.finding_path(paths, finding_id)
        all_excerpts[f"finding:{finding_id}"] = fpath.read_text(encoding="utf-8")
    excerpts = all_excerpts or None

    with connect(root / "ledger.sqlite") as conn:
        stale_marked = mark_stale_agent_runs(conn, paths.repo, older_than_sec=budget.stale_after_sec)
        run_id = start_agent_run(conn, paths.repo, role, task_ref)
        _event(
            paths,
            conn,
            "agent.run.start",
            f"run-{run_id}",
            f"role={role} task_ref={task_ref} max_turns={budget.max_turns} max_wall_sec={budget.max_wall_sec}",
        )
    learnings = recent_lessons_for_brief(root, target=paths.repo)
    brief = render_role_brief(
        role=role,
        intake=intake,
        plan=plan,
        cards=applicable,
        paths=paths,
        excerpts=excerpts,
        learnings=learnings,
    )
    if finding_id:
        brief += (
            f"\n## Finding under review (paths)\n"
            f"- Finding file: `findings/{finding_id}.md` (content quarantined above as untrusted data)\n"
            f"- Lab spec: `labs/{finding_id}/lab.json` (local lab only)\n"
            f"- Verify command: `vidh verify run <target> {finding_id}`\n"
            f"- Gate command context: `vidh candidate gate <target> {finding_id} ...`\n"
        )
    if context.strip():
        brief += f"\n## Additional operator context (trusted)\n{context.strip()}\n"
    brief_path = paths.briefs_dir / f"{role}-run-{run_id}.md"
    brief_path.write_text(brief, encoding="utf-8")

    started = time.monotonic()
    timed_out = False
    exit_code: int | None = None
    stdout = ""
    stderr = ""
    status = "failed"
    detail = ""
    try:
        result = backend.spawn(brief, role=role, timeout_sec=budget.max_wall_sec)
        exit_code = int(result.exit_code)
        stdout = str(result.stdout or "")
        stderr = str(result.stderr or "")
        status = "completed" if exit_code == 0 else "failed"
        detail = f"exit_code={exit_code}"
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        status = "timed-out"
        detail = f"wall-time budget exceeded ({budget.max_wall_sec}s); process killed"
        for name, value in (("stdout", exc.stdout), ("stderr", exc.stderr)):
            text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value or "")
            if name == "stdout":
                stdout = text
            else:
                stderr = text
    except Exception as exc:  # backend failure does not corrupt ledger state
        status = "failed"
        detail = f"backend error: {type(exc).__name__}: {exc}"
    duration = time.monotonic() - started
    stdout = stdout[:MAX_AGENT_OUTPUT_CHARS]
    stderr = stderr[:MAX_AGENT_OUTPUT_CHARS]

    runs_dir = paths.base / "agent_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = runs_dir / f"run-{run_id}.md"
    artifact_path.write_text(
        "\n".join(
            [
                f"# Agent run {run_id} — {role}",
                "",
                f"- status: {status}",
                f"- exit_code: {exit_code}",
                f"- duration_sec: {duration:.3f}",
                f"- task_ref: {task_ref}",
                f"- tool_grant: {ROLE_GRANTS[role]}",
                f"- detail: {detail}",
                "",
                "## stdout",
                "```",
                stdout.rstrip(),
                "```",
                "",
                "## stderr",
                "```",
                stderr.rstrip(),
                "```",
                "",
                "## brief",
                "```markdown",
                brief.rstrip(),
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with connect(root / "ledger.sqlite") as conn:
        finish_agent_run(
            conn,
            run_id,
            status=status,
            exit_code=exit_code,
            detail=detail,
            brief_path=str(brief_path),
            artifact_path=str(artifact_path),
            stdout=stdout,
        )
        _event(
            paths,
            conn,
            "agent.run.finish",
            f"run-{run_id}",
            f"status={status} exit_code={exit_code} stale_marked={stale_marked}",
        )
    return {
        "run_id": run_id,
        "role": role,
        "status": status,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_sec": round(duration, 3),
        "stdout": stdout,
        "stderr": stderr,
        "detail": detail,
        "brief_path": str(brief_path),
        "artifact_path": str(artifact_path),
        "stale_marked": stale_marked,
        "task_ref": task_ref,
    }


def mark_stale_agents(root: str | Path, target: str, *, older_than_sec: int = 3600) -> int:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    with connect(root / "ledger.sqlite") as conn:
        marked = mark_stale_agent_runs(conn, paths.repo, older_than_sec=older_than_sec)
        _event(paths, conn, "agent.stale", "agent_runs", f"marked={marked} older_than_sec={older_than_sec}")
    return marked


def list_agent_runs_for_target(root: str | Path, target: str) -> list[dict]:
    root = config.require_initialized(root)
    paths = _paths(root, target)
    with connect(root / "ledger.sqlite") as conn:
        return [dict(row) for row in list_agent_runs(conn, paths.repo)]


# --------------------------------------------------------------------------- agent pipeline (Phase 3 capstone)


def run_agent_pipeline(
    root: str | Path,
    target: str,
    *,
    backend,
    budget=None,
    task_prefix: str = "pipeline",
    do_verify: bool = False,
    do_report: bool = False,
) -> dict:
    """Run sweep -> (optional per-candidate verify + verifier) -> (optional report) agent pipeline.

    Each agent task is executed with `run_agent_task` (fresh brief, budgets, ledger,
    artifacts) and its structured `json vidh-result` block is ingested through the audited
    workflow functions. Per-candidate failures are recorded in the summary and do not abort
    the remaining candidates; a failed sweep aborts the pipeline.
    """
    from . import agent_ingest
    from .agents import AgentBudget

    root = config.require_initialized(root)
    budget = budget or AgentBudget()
    paths = _paths(root, target)
    config.load_intake(paths)
    load_plan(paths)
    prefix = one_line(task_prefix) or "pipeline"
    summary: dict = {
        "target": paths.repo,
        "task_prefix": prefix,
        "do_verify": do_verify,
        "do_report": do_report,
        "aborted": False,
        "errors": [],
        "candidates": [],
    }

    sweep_run = run_agent_task(
        root,
        target,
        role="sweep",
        backend=backend,
        budget=budget,
        task_ref=f"{prefix}-sweep",
    )
    summary["sweep"] = {
        "run_id": sweep_run["run_id"],
        "status": sweep_run["status"],
        "exit_code": sweep_run["exit_code"],
    }
    if sweep_run["status"] != "completed":
        summary["aborted"] = True
        summary["errors"].append(
            f"sweep run-{sweep_run['run_id']} ended with status {sweep_run['status']} "
            f"(exit_code={sweep_run['exit_code']}); pipeline aborted"
        )
        return summary

    try:
        ingested = agent_ingest.ingest_agent_run(root, target, sweep_run["run_id"])
    except Exception as exc:
        summary["aborted"] = True
        summary["errors"].append(f"sweep ingestion failed: {exc}")
        return summary
    summary["sweep"]["ingest"] = ingested
    candidate_ids = [c["id"] for c in ingested.get("candidates", [])]

    candidate_summaries: list[dict] = []
    for fid in candidate_ids:
        entry: dict = {"id": fid}
        fpath = paths.findings_dir / f"{fid}.md"
        entry["status_before"] = load_finding(fpath).meta.status
        if do_verify:
            lab_file = paths.labs_dir / fid / "lab.json"
            status_now = load_finding(fpath).meta.status
            if lab_file.exists() and status_now in {"TRIAGED", "REPRODUCED", "FIX-TESTED"}:
                try:
                    vres = verify_candidate(root, target, fid)
                    entry["verify"] = {
                        "exit_code": vres["exit_code"],
                        "status": vres["status"],
                        "canary_hits": len(vres["canary_hits"]),
                    }
                except Exception as exc:
                    entry["verify_error"] = f"{type(exc).__name__}: {exc}"
            elif lab_file.exists():
                entry["verify_error"] = f"candidate is {status_now}; verify needs TRIAGED/REPRODUCED/FIX-TESTED"
            else:
                entry["verify"] = "skipped-no-lab"

            status_after = load_finding(fpath).meta.status
            entry["status_after_verify"] = status_after
            if status_after in {"REPRODUCED", "FIX-TESTED"}:
                vrun = run_agent_task(
                    root,
                    target,
                    role="poc-verifier",
                    backend=backend,
                    budget=budget,
                    task_ref=f"{prefix}-verify-{fid}",
                    finding_id=fid,
                )
                entry["verifier_run_id"] = vrun["run_id"]
                entry["verifier_status"] = vrun["status"]
                if vrun["status"] == "completed":
                    try:
                        ving = agent_ingest.ingest_agent_run(root, target, vrun["run_id"])
                        entry["verdict"] = ving.get("verdict")
                        entry["verifier_ingest"] = ving
                    except Exception as exc:
                        entry["verifier_ingest_error"] = f"{type(exc).__name__}: {exc}"
                else:
                    entry["verifier_ingest_error"] = f"verifier run ended {vrun['status']}"
        entry["status_final"] = load_finding(fpath).meta.status
        candidate_summaries.append(entry)
    summary["candidates"] = candidate_summaries

    if do_report:
        finding_ids: list[str] = []
        for entry in candidate_summaries:
            fid = entry["id"]
            if load_finding(paths.findings_dir / f"{fid}.md").meta.status == "FINDING":
                finding_ids.append(fid)
        if finding_ids:
            rrun = run_agent_task(
                root,
                target,
                role="report-writer",
                backend=backend,
                budget=budget,
                task_ref=f"{prefix}-report",
            )
            summary["report"] = {"run_id": rrun["run_id"], "status": rrun["status"]}
            if rrun["status"] == "completed":
                try:
                    summary["report"]["ingest"] = agent_ingest.ingest_agent_run(root, target, rrun["run_id"])
                except Exception as exc:
                    summary["errors"].append(f"report ingestion failed: {exc}")
            else:
                summary["errors"].append(f"report run-{rrun['run_id']} ended {rrun['status']}")
        else:
            summary["report"] = {"skipped": "no FINDING candidates to report"}

    with connect(root / "ledger.sqlite") as conn:
        _event(
            paths,
            conn,
            "agent.pipeline",
            prefix,
            f"candidates={len(candidate_summaries)} verify={do_verify} report={do_report} "
            f"errors={len(summary['errors'])}",
        )
    return summary
