"""High-level pipeline operations shared by the CLI, replay runner, and tests."""

from __future__ import annotations

import json
import re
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
    list_chains,
    record_audit_event,
    record_gates,
    set_audit_status,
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


def render_brief(root: str | Path, target: str, role: str) -> Path:
    from .briefs import ROLE_NAMES, render_role_brief

    root = config.require_initialized(root)
    if role not in ROLE_NAMES:
        raise VidhError(f"unknown role {role!r}; choose from: {', '.join(ROLE_NAMES)}")
    paths = _paths(root, target)
    intake = config.load_intake(paths)
    plan = load_plan(paths)
    cards = cards_mod.load_cards(root / "patterns" / "cards")
    applicable = [c for c in cards if c.id in plan.applicable_cards]
    text = render_role_brief(role=role, intake=intake, plan=plan, cards=applicable, paths=paths)
    paths.briefs_dir.mkdir(parents=True, exist_ok=True)
    out = paths.briefs_dir / f"{role}.md"
    out.write_text(text, encoding="utf-8")
    with connect(root / "ledger.sqlite") as conn:
        _event(paths, conn, "brief.render", f"briefs/{role}.md", f"role={role}")
    return out
