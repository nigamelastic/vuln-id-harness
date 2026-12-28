"""vidh CLI — autonomous vulnerability-identification harness (identification-only, human submits)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import NoReturn

import typer
from pydantic import ValidationError

from . import __version__, config, dupcheck, replay, report, workflow
from . import cards as cards_mod
from .errors import VidhError
from .safety import assert_clean, scan_tree
from .schemas import dump_yaml, load_yaml

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="vidh — identification-only, disclosure-safe vulnerability-identification harness. "
    "Prepares filing-ready reports; a human always submits.",
)
intake_app = typer.Typer(help="Target intake & disclosure-channel policy.")
audit_app = typer.Typer(help="Acquire target artifacts, manage the audit plan and card outcomes.")
candidate_app = typer.Typer(help="Candidate finding records (FIND-*.md) and the state machine.")
card_app = typer.Typer(help="Pattern-card library (second-pass validation).")
brief_app = typer.Typer(help="Fresh-context role briefs for agent orchestration.")
app.add_typer(intake_app, name="intake")
app.add_typer(audit_app, name="audit")
app.add_typer(candidate_app, name="candidate")
app.add_typer(card_app, name="card")
app.add_typer(brief_app, name="brief")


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
    online: bool = typer.Option(False, "--online", help="Perform read-only public advisory checks."),
) -> None:
    """Ledger maintenance (read-only sync; never submits)."""
    try:
        if action != "sync":
            raise VidhError("usage: vidh ledger sync [--online]")
        root = config.require_initialized(_root(ctx))
        with sqlite3.connect(str(root / "ledger.sqlite")) as conn:
            targets = conn.execute("SELECT repo FROM targets ORDER BY repo").fetchall()
        summary = []
        for row in targets:
            repo = row["repo"]
            entry: dict[str, object] = {"repo": repo, "online": online}
            if online and shutil.which("gh"):
                proc = subprocess.run(  # noqa: S603 - fixed read-only gh GET argv
                    ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/security-advisories"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if proc.returncode == 0:
                    try:
                        data = json.loads(proc.stdout or "[]")
                        flat = [i for page in data for i in page] if data and isinstance(data[0], list) else data
                        entry["advisories"] = len(flat)
                    except json.JSONDecodeError:
                        entry["error"] = "unparseable response"
                else:
                    entry["error"] = (proc.stderr or "").strip()[:200]
            summary.append(entry)
        typer.echo(json.dumps(summary, indent=2))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


@app.command("export")
def export_cmd(
    ctx: typer.Context,
    what: str = typer.Argument(..., help="findings"),
    target: str | None = typer.Option(None, "--target"),
    output: str | None = typer.Option(None, "--output"),
) -> None:
    """Export a FINDINGS.md-compatible markdown table."""
    try:
        if what != "findings":
            raise VidhError("usage: vidh export findings [--target T] [--output FILE]")
        text = report.export_findings_markdown(_root(ctx), target)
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
) -> None:
    """Render a fresh-context role brief with tool grants and untrusted-input quarantine."""
    try:
        path = workflow.render_brief(_root(ctx), target, role)
        typer.echo(str(path))
    except (VidhError, ValidationError, OSError) as exc:
        _die(exc)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
