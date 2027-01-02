"""vidh CLI — autonomous vulnerability-identification harness (identification-only, human submits)."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import NoReturn

import typer
from pydantic import ValidationError

from . import (
    __version__,
    agent_ingest,
    config,
    dashboard,
    doctor,
    dupcheck,
    labkit,
    ledgersync,
    replay,
    report,
    workflow,
)
from . import cards as cards_mod
from .agents import ROLE_NAMES, AgentBudget, SubprocessBackend
from .errors import VidhError
from .learnings import add_learning, list_learnings
from .safety import assert_clean, scan_tree
from .schemas import dump_yaml, load_yaml

app = typer.Typer(
    add_completion=True,
    no_args_is_help=True,
    help="vidh — identification-only, disclosure-safe vulnerability-identification harness. "
    "Prepares filing-ready reports; a human always submits.",
)
intake_app = typer.Typer(help="Target intake & disclosure-channel policy.")
audit_app = typer.Typer(help="Acquire target artifacts, manage the audit plan, card outcomes and queue.")
candidate_app = typer.Typer(help="Candidate finding records (FIND-*.md) and the state machine.")
card_app = typer.Typer(help="Pattern-card library (second-pass validation).")
brief_app = typer.Typer(help="Fresh-context role briefs for agent orchestration.")
lab_app = typer.Typer(help="Local-lab scaffolding helpers (identities, compose starter).")
agent_app = typer.Typer(help="Role-scoped agent tasks with budgets, ledger records, and stale handling.")
learn_app = typer.Typer(help="Record and list learnings from exercises (workspace memory).")
app.add_typer(intake_app, name="intake")
app.add_typer(audit_app, name="audit")
app.add_typer(candidate_app, name="candidate")
app.add_typer(card_app, name="card")
app.add_typer(brief_app, name="brief")
app.add_typer(lab_app, name="lab")
app.add_typer(agent_app, name="agent")
app.add_typer(learn_app, name="learn")


def _die(exc: Exception) -> NoReturn:
    typer.echo(f"error: {exc}", err=True)
    raise typer.Exit(code=1)


def _obj(ctx: typer.Context) -> dict:
    if ctx.obj is None:
        ctx.obj = {"workspace": Path.cwd()}
    return ctx.obj


def _root(ctx: typer.Context) -> Path:
    return Path(_obj(ctx)["workspace"])


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vidh {__version__}")
        raise typer.Exit()


@app.callback()
def _callback(
    ctx: typer.Context,
    workspace: str | None = typer.Option(
        None,
        "--workspace",
        "-w",
        envvar="VIDH_WORKSPACE",
        help="Workspace root (default: current directory).",
    ),
    version: bool = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show vidh version and exit."
    ),
) -> None:
    ctx.obj = {"workspace": Path(workspace).expanduser().resolve() if workspace else Path.cwd()}


# --------------------------------------------------------------------------- top-level


@app.command()
def init(ctx: typer.Context) -> None:
    """Scaffold the workspace (vidh.yaml, ledger.sqlite, pattern library); idempotent."""
    try:
        info = workflow.init(_root(ctx))
        typer.echo(json.dumps(info, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("doctor")
def doctor_cmd(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Check environment + workspace health (git/gh, safety gate, ledger, pattern library, findings)."""
    try:
        res = doctor.run_doctor(_root(ctx))
        if as_json:
            typer.echo(json.dumps(res, indent=2))
        else:
            for c in res["checks"]:
                typer.echo(f"[{c['status']:<4}] {c['name']:<20} {c['detail']}")
            typer.echo("OK" if res["ok"] else "FAILED")
        if not res["ok"]:
            raise typer.Exit(code=1)
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("dashboard")
def dashboard_cmd(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json"),
    recent: int = typer.Option(10, "--recent", help="Number of recent agent runs to show."),
) -> None:
    """Show a read-only workspace overview: targets, card coverage, queue, recent runs, doctor."""
    try:
        dash = dashboard.build_dashboard(_root(ctx), recent_runs_limit=recent)
        if as_json:
            typer.echo(json.dumps(dash, indent=2, default=str))
        else:
            typer.echo(dashboard.format_dashboard_text(dash), nl=False)
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("safety")
def safety_check(action: str = typer.Argument("check", help="check")) -> None:
    """Run the safety grep-gate over the vidh source tree (no outbound submission path)."""
    if action != "check":
        typer.echo("usage: vidh safety [check]", err=True)
        raise typer.Exit(code=2)
    pkg_root = Path(__file__).resolve().parent
    violations = scan_tree(pkg_root)
    if violations:
        for v in violations:
            typer.echo(f"VIOLATION {v}", err=True)
        raise typer.Exit(code=1)
    assert_clean(pkg_root)
    typer.echo(f"OK: no forbidden submission/network-write patterns in {pkg_root}")


# --------------------------------------------------------------------------- intake


@intake_app.command("add")
def intake_add_cmd(
    ctx: typer.Context,
    repo: str = typer.Argument(..., help="Target repo in owner/name form."),
    url: str | None = typer.Option(None, "--url"),
    ecosystem: str = typer.Option("unknown", "--ecosystem"),
    default_branch: str = typer.Option("main", "--default-branch"),
    audit_commit: str = typer.Option("", "--audit-commit"),
    latest_tag: str = typer.Option("", "--latest-tag"),
    latest_release_commit: str = typer.Option("", "--latest-release-commit"),
    channel: str = typer.Option(..., "--channel", help="github-pvr | email | vdp | other"),
    contact: str = typer.Option(..., "--contact", help="Private channel contact (URL or email)."),
    policy_url: str = typer.Option("", "--policy-url"),
    cna: str = typer.Option("unknown", "--cna"),
    cvss_version: str = typer.Option("3.1", "--cvss-version"),
    ai_disclosure: str = typer.Option("unknown", "--ai-disclosure", help="true | false | unknown"),
) -> None:
    """Record a validated target intake with its documented private disclosure channel."""
    try:
        intake = workflow.intake_add(
            _root(ctx),
            repo=repo,
            url=url,
            ecosystem=ecosystem,
            default_branch=default_branch,
            audit_commit=audit_commit,
            latest_tag=latest_tag,
            latest_release_commit=latest_release_commit,
            channel=channel,
            contact=contact,
            policy_url=policy_url,
            cna=cna,
            cvss_version=cvss_version,
            ai_disclosure=ai_disclosure,
        )
        typer.echo(dump_yaml(intake.model_dump(by_alias=True)))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@intake_app.command("show")
def intake_show_cmd(ctx: typer.Context, target: str = typer.Argument(...)) -> None:
    """Show the recorded intake for a target."""
    try:
        paths = config.resolve_target(config.require_initialized(_root(ctx)), target)
        data = load_yaml(paths.intake.read_text(encoding="utf-8"))
        typer.echo(dump_yaml(data))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


# --------------------------------------------------------------------------- audit


@audit_app.command("start")
def audit_start_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    offline: bool = typer.Option(False, "--offline", help="Skip clone/network; use existing artifacts."),
    surface: list[str] = typer.Option([], "--surface", "-s", help="Detected surface tag (repeatable)."),
) -> None:
    """Acquire target artifacts, compute applicable cards, write plan.json + sweep brief."""
    try:
        info = workflow.audit_start(_root(ctx), target, offline=offline, surfaces=surface)
        typer.echo(json.dumps(info, indent=2, default=str))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("status")
def audit_status_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show candidate states, gates, card coverage, and chains for a target."""
    try:
        st = workflow.audit_status(_root(ctx), target)
        if as_json:
            typer.echo(json.dumps(st, indent=2))
            return
        typer.echo(f"Target: {st['target']} (audit commit {st['audit_commit']})")
        typer.echo(f"Surfaces: {', '.join(st['surfaces']) or 'none'}")
        typer.echo(
            f"Cards: {st['cards_resolved']}/{st['cards_total']} resolved"
            + (f" — pending: {', '.join(st['cards_pending'])}" if st["cards_pending"] else "")
        )
        typer.echo(f"Findings: {st['findings_count']} — {st['findings_by_status'] or 'none'}")
        typer.echo(f"Chains: {st['chains']}")
        for f in st["findings"]:
            g = f["gates"]
            typer.echo(
                f"  {f['id']} [{f['status']}] {f['class']} | CVSS {f['cvss'] or '-'} | conf {f['confidence'] or '-'} "
                f"| gates R={g['real'] or '-'} N={g['novel'] or '-'} I={g['impact'] or '-'} Q={g['quality'] or '-'} "
                f"| {f['title']}"
            )
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("card")
def audit_card_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    card_id: str = typer.Argument(..., metavar="CARD"),
    result: str = typer.Option(..., "--result", help="PASS | FAIL | SKIP"),
    surface: list[str] = typer.Option([], "--surface", help="Surfaces checked (repeatable)."),
    variant: list[str] = typer.Option([], "--variant", help="Variants tried (repeatable)."),
    reason: str = typer.Option("", "--reason"),
    candidate_id: list[str] = typer.Option([], "--candidate-id", help="Candidate id(s) produced (repeatable)."),
) -> None:
    """Record a pattern-card outcome in plan.json + ledger (every card must have an outcome)."""
    try:
        outcome = workflow.audit_card(
            _root(ctx),
            target,
            card_id,
            result=result,
            surfaces=surface,
            variants=variant,
            reason=reason,
            candidate_ids=candidate_id,
        )
        typer.echo(json.dumps(outcome.model_dump(), indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("report")
def audit_report_cmd(ctx: typer.Context, target: str = typer.Argument(...)) -> None:
    """Render the aggregate AUDIT-REPORT.md (coverage, card outcomes, negatives, limits)."""
    try:
        path = workflow.audit_report(_root(ctx), target)
        typer.echo(str(path))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("enqueue")
def audit_enqueue_cmd(
    ctx: typer.Context,
    repo: str = typer.Argument(..., help="Target repo in owner/name form."),
    note: str = typer.Option("", "--note"),
) -> None:
    """Add a target to the multi-target audit queue (claim-before-start; no double-auditing)."""
    try:
        typer.echo(json.dumps(workflow.audit_queue_add(_root(ctx), repo, note=note), indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("next")
def audit_next_cmd(
    ctx: typer.Context,
    worker: str = typer.Option("worker", "--worker", help="Worker name recorded on the claim."),
    offline: bool = typer.Option(False, "--offline", help="Skip clone/network during audit start."),
    surface: list[str] = typer.Option([], "--surface", "-s", help="Surface tag override (repeatable)."),
) -> None:
    """Atomically claim the next queued target and start its audit if intake exists."""
    try:
        res = workflow.audit_queue_next(_root(ctx), worker=worker, offline=offline, surfaces=surface or None)
        typer.echo(json.dumps(res, indent=2, default=str))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@audit_app.command("queue")
def audit_queue_cmd(
    ctx: typer.Context,
    release: str | None = typer.Option(None, "--release", help="Release a claim back to queued."),
    complete: str | None = typer.Option(None, "--complete", help="Mark a claimed target done."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show the audit queue, or release/complete a claimed target."""
    try:
        root = _root(ctx)
        if release and complete:
            raise VidhError("pass only one of --release or --complete")
        if release:
            changed = workflow.audit_queue_release(root, release, complete=False)
            typer.echo(json.dumps({"repo": release, "released": changed}))
            return
        if complete:
            changed = workflow.audit_queue_release(root, complete, complete=True)
            typer.echo(json.dumps({"repo": complete, "completed": changed}))
            return
        rows = workflow.audit_queue_status(root)
        if as_json:
            typer.echo(json.dumps(rows, indent=2))
            return
        if not rows:
            typer.echo("queue is empty")
        for r in rows:
            typer.echo(
                f"{r['repo']:<40} {r['status']:<8} worker={r.get('worker') or '-'} "
                f"added={r.get('added_at') or '-'} note={r.get('note') or ''}"
            )
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


# --------------------------------------------------------------------------- candidates


@candidate_app.command("new")
def candidate_new_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    title: str = typer.Option(..., "--title"),
    cls: str = typer.Option(..., "--class", help="e.g. 'CWE-918 SSRF'"),
    component: str = typer.Option(..., "--component", help="Named sink/component (file:line)."),
    source: str = typer.Option("hypothesis", "--source"),
    summary: str = typer.Option("", "--summary"),
    preconditions: str = typer.Option("", "--preconditions"),
    root_cause: str = typer.Option("", "--root-cause"),
    attacker_gain: str | None = typer.Option(None, "--attacker-gain"),
    bypass: bool = typer.Option(False, "--bypass", help="Candidate is a bypass of an existing fix."),
) -> None:
    """Create a FIND-*.md candidate (state LEAD) from the finding template."""
    try:
        doc = workflow.candidate_new(
            _root(ctx),
            target,
            title=title,
            cls=cls,
            component=component,
            source=source,
            summary=summary,
            preconditions=preconditions,
            root_cause=root_cause,
            bypass=bypass,
            attacker_gain=attacker_gain,
        )
        typer.echo(doc.meta.id)
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@candidate_app.command("list")
def candidate_list_cmd(ctx: typer.Context, target: str = typer.Argument(...)) -> None:
    """List candidates for a target."""
    try:
        paths = config.resolve_target(config.require_initialized(_root(ctx)), target)
        rows = workflow.list_findings_docs(paths)
        if not rows:
            typer.echo("no candidates")
        for _, doc in rows:
            typer.echo(f"{doc.meta.id}  {doc.meta.status:<11}  {doc.meta.cls}  | {doc.title}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@candidate_app.command("show")
def candidate_show_cmd(
    ctx: typer.Context, target: str = typer.Argument(...), finding_id: str = typer.Argument(..., metavar="ID")
) -> None:
    """Print the finding file."""
    try:
        paths = config.resolve_target(config.require_initialized(_root(ctx)), target)
        typer.echo(config.finding_path(paths, finding_id).read_text(encoding="utf-8"))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@candidate_app.command("advance")
def candidate_advance_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    state: str = typer.Argument(
        ..., help="TRIAGED | REPRODUCED | FIX-TESTED | DROP | QUEUE | NEAR-MISS | DUPLICATE | KNOWN"
    ),
    reason: str = typer.Option("", "--reason"),
    hypothesis: str | None = typer.Option(None, "--hypothesis"),
    sink: str | None = typer.Option(None, "--sink"),
    patch: str | None = typer.Option(None, "--patch", help="Patch path (relative to target dir or root)."),
    regression_result: str | None = typer.Option(None, "--regression-result"),
) -> None:
    """Advance a candidate through a legal state transition with prerequisite checks."""
    try:
        doc = workflow.candidate_advance(
            _root(ctx),
            target,
            finding_id,
            state,
            reason=reason,
            hypothesis=hypothesis,
            sink=sink,
            patch=patch,
            regression_result=regression_result,
        )
        typer.echo(f"{doc.meta.id} -> {doc.meta.status}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@candidate_app.command("gate")
def candidate_gate_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    real: str | None = typer.Option(None, "--real", help="PASS | FAIL"),
    novel: str | None = typer.Option(None, "--novel"),
    impact: str | None = typer.Option(None, "--impact"),
    quality: str | None = typer.Option(None, "--quality"),
    attacker_gain: str | None = typer.Option(None, "--attacker-gain"),
    counterevidence: str | None = typer.Option(None, "--counterevidence", help="Strongest case against."),
    confidence: str | None = typer.Option(None, "--confidence", help="High | Medium | Low"),
    confidence_rationale: str | None = typer.Option(None, "--confidence-rationale"),
    severity_change: str | None = typer.Option(None, "--severity-change"),
    cvss: str | None = typer.Option(None, "--cvss"),
    cvss_justification: str | None = typer.Option(None, "--cvss-justification"),
    cvss_anchors: str | None = typer.Option(None, "--cvss-anchors"),
    cvss_checks: str | None = typer.Option(None, "--cvss-checks"),
    verifier_verdict: str | None = typer.Option(None, "--verifier-verdict"),
    bypass: bool | None = typer.Option(None, "--bypass/--no-bypass"),
    fix_original: str | None = typer.Option(None, "--fix-original"),
    fix_retest: str | None = typer.Option(None, "--fix-retest"),
    fix_adjacent: str | None = typer.Option(None, "--fix-adjacent"),
    fix_depth: str | None = typer.Option(None, "--fix-depth", help="surface | root-cause"),
    fix_verdict: str | None = typer.Option(None, "--fix-verdict"),
    patch: str | None = typer.Option(None, "--patch"),
    regression_result: str | None = typer.Option(None, "--regression-result"),
    disposition: str | None = typer.Option(None, "--disposition", help="finding | drop | queue"),
    reason: str = typer.Option("", "--reason"),
    evidence_real: str | None = typer.Option(None, "--evidence-real"),
    evidence_novel: str | None = typer.Option(None, "--evidence-novel"),
    evidence_impact: str | None = typer.Option(None, "--evidence-impact"),
    evidence_quality: str | None = typer.Option(None, "--evidence-quality"),
) -> None:
    """Record four gates + counterevidence/CVSS/novelty/verifier/fix-verification; resolve candidate."""
    try:
        doc = workflow.candidate_gate(
            _root(ctx),
            target,
            finding_id,
            real=real,
            novel=novel,
            impact=impact,
            quality=quality,
            attacker_gain=attacker_gain,
            counterevidence=counterevidence,
            confidence=confidence,
            confidence_rationale=confidence_rationale,
            severity_change=severity_change,
            cvss=cvss,
            cvss_justification=cvss_justification,
            cvss_anchors=cvss_anchors,
            cvss_checks=cvss_checks,
            verifier_verdict=verifier_verdict,
            bypass=bypass,
            fix_original=fix_original,
            fix_retest=fix_retest,
            fix_adjacent=fix_adjacent,
            fix_depth=fix_depth,
            fix_verdict=fix_verdict,
            patch=patch,
            regression_result=regression_result,
            disposition=disposition,
            reason=reason,
            evidence_real=evidence_real,
            evidence_novel=evidence_novel,
            evidence_impact=evidence_impact,
            evidence_quality=evidence_quality,
        )
        typer.echo(f"{doc.meta.id} -> {doc.meta.status}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


# --------------------------------------------------------------------------- verify / dup-check / report / handoff


@app.command("verify")
def verify_cmd(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="run"),
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    lab: str | None = typer.Option(None, "--lab", help="Lab spec JSON (default labs/<id>/lab.json)."),
    timeout: int | None = typer.Option(None, "--timeout"),
) -> None:
    """Run a candidate's local-lab PoC under the local-only network guard; capture observed output."""
    try:
        if action != "run":
            raise VidhError("usage: vidh verify run <target> <id>")
        res = workflow.verify_candidate(_root(ctx), target, finding_id, lab_path=lab, timeout=timeout)
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("dup-check")
def dup_check_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    offline: bool = typer.Option(False, "--offline"),
    results_file: str | None = typer.Option(None, "--results-file", help="Recorded query/results JSON (offline)."),
    duplicate_of: str | None = typer.Option(None, "--duplicate-of", help="Mark candidate DUPLICATE of this reference."),
) -> None:
    """Run/record the read-only novelty search battery into the finding."""
    try:
        res = dupcheck.run_dup_check(
            _root(ctx),
            target,
            finding_id,
            offline=offline,
            results_file=results_file,
            duplicate_of=duplicate_of,
        )
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("report")
def report_cmd(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="gen"),
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    human_override: str | None = typer.Option(
        None, "--human-override", help="Record human override for the one-root-cause guard ('name: reason')."
    ),
) -> None:
    """Render a filing-ready report package for a FINDING candidate (10 sections)."""
    try:
        if action != "gen":
            raise VidhError("usage: vidh report gen <target> <id>")
        path = report.generate_report(_root(ctx), target, finding_id, human_override=human_override)
        typer.echo(str(path))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("handoff")
def handoff_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    finding_id: str | None = typer.Option(None, "--id"),
) -> None:
    """Write local human-submission packages (never submits; SIGNED-OFF is human-created)."""
    try:
        res = report.make_handoff(_root(ctx), target, finding_id)
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("replay")
def replay_cmd(
    fixture_dir: str = typer.Argument(..., help="Fixture directory containing fixture.json."),
    workspace: str | None = typer.Option(None, "--workspace", "-w", help="Use this workspace instead of a temp dir."),
    keep: bool = typer.Option(False, "--keep", help="Keep the temporary workspace for inspection."),
) -> None:
    """Run a replay fixture end-to-end offline and verify expected verdicts/report/handoff."""
    try:
        res = replay.run_replay(fixture_dir, workspace=workspace, keep=keep)
        typer.echo(json.dumps(res, indent=2))
        if not res["passed"]:
            raise typer.Exit(code=1)
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("chain")
def chain_cmd(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="add"),
    target: str = typer.Argument(...),
    ids: str = typer.Option(..., "--ids", help="Comma-separated finding ids in chain order."),
    link_evidence: list[str] = typer.Option([], "--link-evidence", help="Verified evidence per link (repeatable)."),
    end_state_impact: str = typer.Option(..., "--end-state-impact"),
    combined_cvss: str | None = typer.Option(None, "--combined-cvss"),
) -> None:
    """Record a verified attack chain across GATED/FINDING candidates (end-state scored; never merged)."""
    try:
        if action != "add":
            raise VidhError("usage: vidh chain add <target> --ids A,B --link-evidence ...")
        finding_ids = [x.strip() for x in ids.split(",") if x.strip()]
        chain_id = workflow.chain_add(
            _root(ctx),
            target,
            finding_ids=finding_ids,
            link_evidences=link_evidence,
            end_state_impact=end_state_impact,
            combined_cvss=combined_cvss,
        )
        typer.echo(f"chain-{chain_id} recorded")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("ledger")
def ledger_cmd(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="sync"),
    online: bool = typer.Option(False, "--online", help="Read-only refresh of external advisory state."),
) -> None:
    """Ledger maintenance (read-only sync for findings with an advisory_url; never submits)."""
    try:
        if action != "sync":
            raise VidhError("usage: vidh ledger sync [--online]")
        root = config.require_initialized(_root(ctx))
        summary = ledgersync.sync_ledger(root, online=online)
        typer.echo(json.dumps(summary, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("export")
def export_cmd(
    ctx: typer.Context,
    what: str = typer.Argument(..., help="findings"),
    target: str | None = typer.Option(None, "--target"),
    output: str | None = typer.Option(None, "--output"),
    include_learnings: bool = typer.Option(True, "--learnings/--no-learnings", help="Include learnings section."),
) -> None:
    """Export a FINDINGS.md-compatible markdown table (optionally with learnings)."""
    try:
        if what != "findings":
            raise VidhError("usage: vidh export findings [--target T] [--output FILE]")
        text = report.export_findings_markdown(_root(ctx), target, include_learnings=include_learnings)
        if output:
            Path(output).write_text(text, encoding="utf-8")
            typer.echo(output)
        else:
            typer.echo(text)
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


# --------------------------------------------------------------------------- cards + briefs


def _cards_dir(root: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    ws = root / "patterns" / "cards"
    if ws.is_dir():
        return ws
    return config.SEED_DIR / "patterns" / "cards"


@card_app.command("list")
def card_list_cmd(
    ctx: typer.Context,
    cards_dir: str | None = typer.Option(None, "--cards-dir"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List pattern cards in the library."""
    try:
        cards = cards_mod.load_cards(_cards_dir(_root(ctx), cards_dir))
        if as_json:
            typer.echo(
                json.dumps(
                    [{"id": c.id, "title": c.title, "tags": c.surface_tags, "cwes": c.cwes} for c in cards],
                    indent=2,
                )
            )
            return
        for c in cards:
            typer.echo(f"{c.id} | {','.join(c.surface_tags)} | {c.title}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@card_app.command("validate")
def card_validate_cmd(ctx: typer.Context, cards_dir: str | None = typer.Option(None, "--cards-dir")) -> None:
    """Validate every card against PATTERN-CARD-SCHEMA."""
    try:
        stats = cards_mod.validate_library(_cards_dir(_root(ctx), cards_dir))
        typer.echo(f"OK: {stats['cards']} pattern cards valid")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@brief_app.command("render")
def brief_render_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    role: str = typer.Option(..., "--role", help="sweep | poc-verifier | chain-analyst | report-writer"),
    finding: str | None = typer.Option(None, "--finding", help="Include a candidate finding (quarantined)."),
) -> None:
    """Render a fresh-context role brief with tool grants, methodology excerpts, and input quarantine."""
    try:
        path = workflow.render_brief(_root(ctx), target, role, finding_id=finding)
        typer.echo(str(path))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@lab_app.command("init")
def lab_init_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    finding_id: str = typer.Argument(..., metavar="ID"),
    compose: bool = typer.Option(False, "--compose", help="Also write a local-only docker-compose starter."),
) -> None:
    """Scaffold labs/<id>/ with PoC README, sample lab spec, two synthetic identities, optional compose."""
    try:
        res = labkit.write_lab_scaffold(_root(ctx), target, finding_id, compose=compose)
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@agent_app.command("run")
def agent_run_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    role: str = typer.Option(..., "--role", help=f"Role: {', '.join(ROLE_NAMES)}"),
    backend_cmd: str | None = typer.Option(
        None, "--backend-cmd", help="Host agent CLI argv (defaults to $VIDH_AGENT_CMD)."
    ),
    task_ref: str = typer.Option("", "--task-ref"),
    timeout: int = typer.Option(600, "--timeout", help="Wall-clock budget in seconds."),
    max_turns: int = typer.Option(1, "--max-turns"),
    stale_after: int = typer.Option(3600, "--stale-after", help="Mark older running tasks stale (seconds)."),
    context: str = typer.Option("", "--context", help="Trusted extra operator context for the brief."),
    finding: str | None = typer.Option(
        None, "--finding", help="Include this candidate finding (quarantined) in the brief."
    ),
    ingest: bool = typer.Option(
        False, "--ingest", help="Validate + apply the run's structured `json vidh-result` block."
    ),
) -> None:
    """Run one role-scoped agent task with a fresh brief, budget caps, ledger record, and artifacts."""
    try:
        raw_cmd = backend_cmd or os.environ.get("VIDH_AGENT_CMD", "")
        if not raw_cmd.strip():
            raise VidhError("no backend command: pass --backend-cmd or set VIDH_AGENT_CMD")
        argv = shlex.split(raw_cmd)
        backend = SubprocessBackend(argv)
        budget = AgentBudget(max_turns=max_turns, max_wall_sec=timeout, stale_after_sec=stale_after)
        res = workflow.run_agent_task(
            _root(ctx),
            target,
            role=role,
            backend=backend,
            budget=budget,
            task_ref=task_ref,
            context=context,
            finding_id=finding,
        )
        if ingest:
            res["ingest"] = agent_ingest.ingest_agent_run(_root(ctx), target, res["run_id"])
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError, ValueError) as exc:
        _die(exc)


def _parse_run_id(raw: str) -> int:
    text = raw.strip().lower()
    if text.startswith("run-"):
        text = text[4:]
    try:
        value = int(text)
    except ValueError as exc:
        raise VidhError(f"invalid run id {raw!r} (expected a number or run-<number>)") from exc
    if value < 1:
        raise VidhError(f"invalid run id {raw!r}")
    return value


@agent_app.command("pipeline")
def agent_pipeline_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    backend_cmd: str | None = typer.Option(
        None, "--backend-cmd", help="Host agent CLI argv (defaults to $VIDH_AGENT_CMD)."
    ),
    task_prefix: str = typer.Option("pipeline", "--task-prefix"),
    timeout: int = typer.Option(600, "--timeout", help="Per-task wall-clock budget in seconds."),
    max_turns: int = typer.Option(1, "--max-turns"),
    stale_after: int = typer.Option(3600, "--stale-after", help="Mark older running tasks stale (seconds)."),
    do_verify: bool = typer.Option(
        False, "--verify", help="Run lab PoCs (where staged) + verifier agent per new candidate."
    ),
    do_report: bool = typer.Option(False, "--report", help="Also run the report-writer agent for FINDING candidates."),
) -> None:
    """Run sweep -> (verify + verifier) -> (report) with structured-result ingestion at each step."""
    try:
        raw_cmd = backend_cmd or os.environ.get("VIDH_AGENT_CMD", "")
        if not raw_cmd.strip():
            raise VidhError("no backend command: pass --backend-cmd or set VIDH_AGENT_CMD")
        backend = SubprocessBackend(shlex.split(raw_cmd))
        budget = AgentBudget(max_turns=max_turns, max_wall_sec=timeout, stale_after_sec=stale_after)
        res = workflow.run_agent_pipeline(
            _root(ctx),
            target,
            backend=backend,
            budget=budget,
            task_prefix=task_prefix,
            do_verify=do_verify,
            do_report=do_report,
        )
        typer.echo(json.dumps(res, indent=2))
        if res.get("aborted") or res.get("errors"):
            raise typer.Exit(code=1)
    except (VidhError, ValidationError, OSError, ValueError) as exc:
        _die(exc)


@agent_app.command("ingest")
def agent_ingest_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    run_id: str | None = typer.Argument(None, metavar="RUN_ID", help="Run id (e.g. 3 or run-3)."),
    file: str | None = typer.Option(
        None, "--file", "-f", help="Manual mode: read a JSON result or fenced block from this file ('-' for stdin)."
    ),
    role: str | None = typer.Option(
        None, "--role", help="Manual mode: role that produced the result (required with --file)."
    ),
) -> None:
    """Validate + apply a structured `json vidh-result` block (from a run, or from a file for manual use)."""
    try:
        root = _root(ctx)
        if file is not None:
            if run_id is not None:
                raise VidhError("pass either RUN_ID or --file, not both")
            if not role:
                raise VidhError("--role is required with --file (sweep|poc-verifier|chain-analyst|report-writer)")
            res = agent_ingest.ingest_result_file(root, target, role, file)
        else:
            if run_id is None:
                raise VidhError("pass RUN_ID, or use --file PATH --role ROLE for manual ingestion")
            if role is not None:
                raise VidhError("--role is only used with --file")
            res = agent_ingest.ingest_agent_run(root, target, _parse_run_id(run_id))
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError, ValueError) as exc:
        _die(exc)


@agent_app.command("check-result")
def agent_check_result_cmd(
    role: str = typer.Option(..., "--role", help="Role that produced the result."),
    file: str = typer.Option(..., "--file", "-f", help="Result file ('-' for stdin)."),
) -> None:
    """Validate a structured `json vidh-result` block or raw JSON file (no workspace mutation)."""
    try:
        res = agent_ingest.check_result_file(role, file)
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError, ValueError) as exc:
        _die(exc)


@agent_app.command("runs")
def agent_runs_cmd(
    ctx: typer.Context,
    target: str = typer.Argument(...),
    mark_stale: int | None = typer.Option(
        None, "--mark-stale", help="Mark running tasks older than N seconds as stale before listing."
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List agent task runs for a target (and optionally mark stale running tasks)."""
    try:
        root = _root(ctx)
        marked = None
        if mark_stale is not None:
            marked = workflow.mark_stale_agents(root, target, older_than_sec=mark_stale)
        rows = workflow.list_agent_runs_for_target(root, target)
        if as_json:
            typer.echo(json.dumps({"marked_stale": marked, "runs": rows}, indent=2, default=str))
            return
        if marked is not None:
            typer.echo(f"marked stale: {marked}")
        if not rows:
            typer.echo("no agent runs")
        for r in rows:
            ingested = "yes" if r.get("ingested_at") else "no"
            typer.echo(
                f"run-{r['id']} {r['role']:<13} {r['status']:<10} exit={r.get('exit_code')} ingested={ingested} "
                f"ref={r.get('task_ref')} detail={r.get('detail') or ''}"
            )
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@agent_app.command("grants")
def agent_grants_cmd(as_json: bool = typer.Option(False, "--json")) -> None:
    """Show least-privilege tool grants per role."""
    try:
        from .agents import ROLE_GRANTS, ROLE_TOOLS, grant_summary

        if as_json:
            payload = {role: {**ROLE_GRANTS[role].__dict__, "tools": sorted(ROLE_TOOLS[role])} for role in ROLE_NAMES}
            typer.echo(json.dumps(payload, indent=2))
            return
        for role in ROLE_NAMES:
            typer.echo(f"{role:<14} {grant_summary(role)}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@learn_app.command("add")
def learn_add_cmd(
    ctx: typer.Context,
    target: str | None = typer.Option(None, "--target", "-t", help="Target repo or slug (optional)."),
    kind: str = typer.Option("note", "--kind", help="confirmed|false-positive|duplicate|near-miss|note"),
    title: str = typer.Option(..., "--title"),
    lesson: str = typer.Option(..., "--lesson"),
    refs: str = typer.Option("", "--refs", help="Optional refs: finding id, GHSA, PR, card, etc."),
) -> None:
    """Record a learning from an exercise into workspace memory (used in future briefs)."""
    try:
        res = add_learning(_root(ctx), target=target, kind=kind, title=title, lesson=lesson, refs=refs)
        typer.echo(json.dumps(res, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@learn_app.command("list")
def learn_list_cmd(
    ctx: typer.Context,
    target: str | None = typer.Option(None, "--target", "-t"),
    limit: int = typer.Option(20, "--limit"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List recent learnings (global or per-target)."""
    try:
        rows = list_learnings(_root(ctx), target=target, limit=limit)
        if as_json:
            typer.echo(json.dumps(rows, indent=2))
            return
        if not rows:
            typer.echo("no learnings yet")
            return
        for r in rows:
            if "raw" in r:
                typer.echo(f"- {r['raw']}")
            elif "scope" in r:
                typer.echo(f"- {r['ts']} [{r['scope']}/{r['kind']}] {r['title']} — {r['lesson']}")
            else:
                typer.echo(f"- {r['ts']} [{r.get('kind', 'note')}] {r['title']} — {r['lesson']}")
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
