"""Validate structured agent results and apply them via the audited workflow functions.

Agents finish with one fenced block tagged `json vidh-result`. Ingestion never
bypasses the state machine, gate checks, card validation, or report guards: every
mutation goes through the same workflow functions the CLI uses.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, ValidationError

from . import cards as cards_mod
from . import config, report, workflow
from .errors import GateError, NotFoundError, VidhError
from .findings import load_finding, save_finding
from .ledger import (
    connect,
    current_audit,
    get_agent_run,
    mark_agent_run_ingested,
    record_audit_event,
    upsert_finding,
)
from .schemas import (
    AGENT_RESULT_MODELS,
    ChainAgentResult,
    Hypothesis,
    ReportAgentResult,
    SweepAgentResult,
    VerifierAgentResult,
)
from .textutil import is_placeholder, one_line

RESULT_BLOCK_RE = re.compile(r"```[ \t]*json[ \t]+vidh-result[ \t]*\r?\n(.*?)\r?\n```", re.DOTALL | re.IGNORECASE)


def extract_result_block(stdout: str) -> str:
    """Return the last ```json vidh-result fenced block body in *stdout*."""
    matches = list(RESULT_BLOCK_RE.finditer(stdout or ""))
    if not matches:
        raise VidhError(
            "no ```json vidh-result``` block found in agent output "
            "(the brief requires exactly one structured result block)"
        )
    block = matches[-1].group(1).strip()
    if is_placeholder(block):
        raise VidhError("the ```json vidh-result``` block is empty")
    return block


def parse_agent_result(role: str, stdout: str) -> BaseModel:
    """Parse a structured agent result from fenced block or raw JSON text."""
    model = AGENT_RESULT_MODELS.get(role)
    if model is None:
        raise VidhError(f"no structured result schema for role {role!r}")
    try:
        block = extract_result_block(stdout)
        source = "fenced json vidh-result block"
    except VidhError:
        raw = (stdout or "").strip()
        if raw.startswith("{"):
            block = raw
            source = "raw JSON"
        else:
            raise VidhError(
                "no ```json vidh-result``` block found in agent output (and input is not a raw JSON object)"
            ) from None
    try:
        data = json.loads(block)
    except json.JSONDecodeError as exc:
        raise VidhError(f"agent result ({source}) is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise VidhError("agent result must be a JSON object")
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise VidhError(f"agent result failed schema validation for role {role!r}: {exc}") from exc


def _event(root, conn, paths, action: str, ref: str, detail: str) -> None:
    record_audit_event(
        root,
        conn,
        actor="agent",
        action=action,
        repo=paths.repo,
        ref=ref,
        detail=detail,
        journal_path=paths.journal,
    )


def _ingest_sweep(root, paths: config.TargetPaths, result: SweepAgentResult) -> dict:
    # Pre-validate everything before mutating the workspace.
    known_cards = sorted(c.id for c in cards_mod.load_cards(root / "patterns" / "cards"))
    for outcome in result.card_outcomes:
        if not any(c == outcome.card or c.startswith(outcome.card) for c in known_cards):
            raise VidhError(f"unknown pattern card {outcome.card!r} in agent result")

    ref_to_id: dict[str, str] = {}
    created: list[dict] = []
    for cand in result.candidates:
        doc = workflow.candidate_new(
            root,
            paths.repo,
            title=cand.title,
            cls=cand.cls,
            component=cand.component,
            source=cand.source,
            summary=cand.summary,
            preconditions=cand.preconditions,
            root_cause=cand.root_cause,
            bypass=cand.bypass,
            attacker_gain=cand.attacker_gain,
        )
        status = doc.meta.status
        if not is_placeholder(cand.summary):
            doc = workflow.candidate_advance(
                root, paths.repo, doc.meta.id, "TRIAGED", hypothesis=cand.summary, sink=cand.component
            )
            status = doc.meta.status
        ref_to_id[cand.ref] = doc.meta.id
        created.append({"ref": cand.ref, "id": doc.meta.id, "status": status})

    for outcome in result.card_outcomes:
        workflow.audit_card(
            root,
            paths.repo,
            outcome.card,
            result=outcome.result,
            surfaces=outcome.surfaces,
            variants=outcome.variants,
            reason=outcome.reason,
            candidate_ids=[ref_to_id[r] for r in outcome.candidate_refs],
        )

    added = updated = 0
    if result.hypotheses:
        plan = workflow.load_plan(paths)
        by_id = {h.id: h for h in plan.hypotheses}
        max_num = 0
        for h in plan.hypotheses:
            m = re.fullmatch(r"H-(\d+)", h.id)
            if m:
                max_num = max(max_num, int(m.group(1)))
        for ah in result.hypotheses:
            hid = (ah.id or "").strip()
            if hid and hid in by_id:
                h = by_id[hid]
                h.title, h.source, h.status, h.notes = ah.title, ah.source, ah.status, ah.notes
                updated += 1
                continue
            if not hid:
                max_num += 1
                hid = f"H-{max_num:02d}"
                while hid in by_id:
                    max_num += 1
                    hid = f"H-{max_num:02d}"
            hyp = Hypothesis(id=hid, title=ah.title, source=ah.source, status=ah.status, notes=ah.notes)
            plan.hypotheses.append(hyp)
            by_id[hid] = hyp
            added += 1
            m = re.fullmatch(r"H-(\d+)", hid)
            if m:
                max_num = max(max_num, int(m.group(1)))
        workflow.save_plan(paths, plan)

    return {
        "candidates": created,
        "card_outcomes": len(result.card_outcomes),
        "hypotheses_added": added,
        "hypotheses_updated": updated,
        "notes": result.notes,
    }


def _ingest_verifier(root, paths: config.TargetPaths, result: VerifierAgentResult, run_id: int | str) -> dict:
    path = config.finding_path(paths, result.finding_id)
    doc = load_finding(path)
    terminal = {"FINDING", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}
    if doc.meta.status in terminal:
        raise GateError(f"cannot record a verifier verdict on terminal candidate {doc.meta.id} ({doc.meta.status})")
    control = "unknown" if result.control_safe is None else str(result.control_safe).lower()
    label = f"run-{run_id}" if isinstance(run_id, int) else str(run_id)
    doc.meta.verifier_verdict = (
        f"Agent verifier ({label}): {result.verdict} — reproduces={str(result.reproduces).lower()}; "
        f"control_safe={control}; notes: {one_line(result.notes)}"
    )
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
        _event(
            root,
            conn,
            paths,
            "agent.ingest.verdict",
            result.finding_id,
            f"{label} verdict={result.verdict} reproduces={result.reproduces}",
        )
    return {
        "finding_id": result.finding_id,
        "verdict": result.verdict,
        "reproduces": result.reproduces,
        "control_safe": result.control_safe,
        "status": doc.meta.status,
    }


def _ingest_chain(root, paths: config.TargetPaths, result: ChainAgentResult) -> dict:
    created: list[int] = []
    for item in result.chains:
        cid = workflow.chain_add(
            root,
            paths.repo,
            finding_ids=item.finding_ids,
            link_evidences=item.link_evidences,
            end_state_impact=item.end_state_impact,
            combined_cvss=item.combined_cvss,
        )
        created.append(cid)
    return {"chains": created}


def _ingest_report(root, paths: config.TargetPaths, result: ReportAgentResult) -> dict:
    # Pre-validate: only FINDING candidates may be rendered.
    for fid in result.finding_ids:
        doc = load_finding(config.finding_path(paths, fid))
        if doc.meta.status != "FINDING":
            raise GateError(f"report ingestion requires FINDING candidates only ({fid} is {doc.meta.status})")
    reports = [str(report.generate_report(root, paths.repo, fid)) for fid in result.finding_ids]
    return {"reports": reports}


def _apply_result(
    root: str | Path,
    paths: config.TargetPaths,
    role: str,
    result: BaseModel,
    *,
    verifier_label: int | str = "manual",
) -> dict:
    if isinstance(result, SweepAgentResult):
        summary = _ingest_sweep(root, paths, result)
    elif isinstance(result, VerifierAgentResult):
        summary = _ingest_verifier(root, paths, result, verifier_label)
    elif isinstance(result, ChainAgentResult):
        summary = _ingest_chain(root, paths, result)
    elif isinstance(result, ReportAgentResult):
        summary = _ingest_report(root, paths, result)
    else:  # pragma: no cover - AGENT_RESULT_MODELS keeps this unreachable
        raise VidhError(f"unsupported agent result type for role {role!r}")
    summary.update({"role": role, "target": paths.repo})
    return summary


def _read_result_text(file: str | Path) -> tuple[str, str]:
    if str(file) == "-":
        import sys

        return sys.stdin.read(), "<stdin>"
    source = str(Path(file))
    try:
        return Path(file).read_text(encoding="utf-8"), source
    except OSError as exc:
        raise VidhError(f"cannot read result file {source}: {exc}") from exc


def check_result_file(role: str, file: str | Path) -> dict:
    """Validate a structured agent result file without mutating any workspace."""
    text, source = _read_result_text(file)
    result = parse_agent_result(role, text)
    summary: dict = {"ok": True, "role": role, "source": source, "kind": getattr(result, "kind", role)}
    if isinstance(result, SweepAgentResult):
        summary.update(
            {
                "hypotheses": len(result.hypotheses),
                "candidates": [{"ref": c.ref, "title": c.title, "class": c.cls} for c in result.candidates],
                "card_outcomes": len(result.card_outcomes),
            }
        )
    elif isinstance(result, VerifierAgentResult):
        summary.update(
            {
                "finding_id": result.finding_id,
                "verdict": result.verdict,
                "reproduces": result.reproduces,
                "control_safe": result.control_safe,
            }
        )
    elif isinstance(result, ChainAgentResult):
        summary.update({"chains": len(result.chains)})
    elif isinstance(result, ReportAgentResult):
        summary.update({"finding_ids": result.finding_ids})
    return summary


def ingest_result_file(root: str | Path, target: str, role: str, file: str | Path) -> dict:
    """Validate a structured result from a file (or '-') and apply it via audited workflow functions.

    The file may contain either the raw JSON object or a fenced ```json vidh-result``` block.
    This enables manual use of the structured pipeline without a host-agent backend CLI.
    """
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    text, source = _read_result_text(file)
    result = parse_agent_result(role, text)
    summary = _apply_result(root, paths, role, result, verifier_label="manual")
    with connect(root / "ledger.sqlite") as conn:
        _event(
            root,
            conn,
            paths,
            "agent.ingest",
            f"file:{Path(source).name if source != '<stdin>' else 'stdin'}",
            json.dumps(summary, default=str)[:1000],
        )
    summary.update({"source": source})
    return summary


def ingest_agent_run(root: str | Path, target: str, run_id: int) -> dict:
    """Validate run-*run_id*'s structured result and apply it via audited workflow functions."""
    root = config.require_initialized(root)
    paths = config.resolve_target(root, target)
    with connect(root / "ledger.sqlite") as conn:
        row = get_agent_run(conn, run_id)
        if row is None:
            raise NotFoundError(f"agent run {run_id} not found")
        if row["repo"] != paths.repo:
            raise VidhError(f"agent run {run_id} belongs to {row['repo']}, not {paths.repo}")
        if row["status"] != "completed":
            raise VidhError(
                f"cannot ingest run-{run_id}: status is {row['status']} (only completed runs can be ingested)"
            )
        if row["ingested_at"]:
            raise VidhError(f"run-{run_id} was already ingested at {row['ingested_at']}")
        role = str(row["role"])
        stdout = str(row["stdout"] or "")

    result = parse_agent_result(role, stdout)
    summary = _apply_result(root, paths, role, result, verifier_label=run_id)

    with connect(root / "ledger.sqlite") as conn:
        mark_agent_run_ingested(conn, run_id)
        _event(
            root,
            conn,
            paths,
            "agent.ingest",
            f"run-{run_id}",
            json.dumps(summary, default=str)[:1000],
        )
    summary.update({"run_id": run_id, "source": f"run-{run_id}"})
    return summary
