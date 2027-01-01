"""Workspace dashboard: targets, queue, recent agent runs, and doctor summary (read-only)."""

from __future__ import annotations

from pathlib import Path

from . import config, doctor, workflow
from .errors import VidhError
from .findings import load_finding
from .learnings import list_learnings
from .ledger import connect, list_recent_agent_runs, queue_list


def _target_summary(root: Path, tdir: Path) -> dict:
    data = config.load_yaml((tdir / "intake.yaml").read_text(encoding="utf-8"))
    repo = data["target"]["repo"]
    paths = config.target_paths(root, tdir.name, repo)
    by_status: dict[str, int] = {}
    broken = 0
    total = 0
    for fpath in sorted((tdir / "findings").glob("FIND-*.md")):
        total += 1
        try:
            doc = load_finding(fpath)
            by_status[doc.meta.status] = by_status.get(doc.meta.status, 0) + 1
        except Exception:
            broken += 1
    entry: dict = {
        "repo": repo,
        "slug": tdir.name,
        "stage": "intake-only",
        "audit_commit": data.get("scope", {}).get("audit_commit", ""),
        "card_coverage": None,
        "findings_total": total,
        "findings_by_status": by_status,
        "findings_unparseable": broken,
    }
    plan_path = tdir / "plan.json"
    if plan_path.exists():
        try:
            plan = workflow.load_plan(paths)
            resolved = sum(1 for o in plan.card_outcomes if o.result is not None)
            entry["stage"] = plan.status
            entry["card_coverage"] = {
                "resolved": resolved,
                "total": len(plan.card_outcomes),
                "pending": [o.card for o in plan.card_outcomes if o.result is None],
            }
        except Exception as exc:
            entry["plan_error"] = str(exc)
    audit_report = tdir / "AUDIT-REPORT.md"
    entry["has_audit_report"] = audit_report.exists()
    entry["queue"] = None
    # next-action hint
    cov = entry.get("card_coverage")
    statuses = entry.get("findings_by_status") or {}
    if cov is None:
        entry["next_action"] = "run `vidh audit start`"
    elif statuses.get("FINDING"):
        entry["next_action"] = "generate report/handoff (`vidh report gen` / `vidh handoff`)"
    elif statuses.get("REPRODUCED") or statuses.get("FIX-TESTED"):
        entry["next_action"] = "gate candidate (`vidh candidate gate ...`)"
    elif statuses.get("TRIAGED"):
        entry["next_action"] = "stage lab PoC and run `vidh verify run`"
    elif cov.get("pending"):
        entry["next_action"] = "complete card outcomes / run sweep"
    elif not entry["has_audit_report"]:
        entry["next_action"] = "write audit report (`vidh audit report`)"
    else:
        entry["next_action"] = "review learnings / pick next target"
    return entry


def build_dashboard(root: str | Path, *, recent_runs_limit: int = 10) -> dict:
    """Aggregate a read-only overview of the workspace (targets, queue, runs, doctor)."""
    if isinstance(root, str):
        root = Path(root)
    root = config.require_initialized(root)
    workspaces = root / "workspaces"
    targets: list[dict] = []
    if workspaces.is_dir():
        for tdir in sorted(workspaces.iterdir()):
            if tdir.is_dir() and (tdir / "intake.yaml").exists():
                try:
                    targets.append(_target_summary(root, tdir))
                except Exception as exc:  # keep dashboard usable even if one intake is malformed
                    targets.append(
                        {
                            "repo": None,
                            "slug": tdir.name,
                            "stage": "error",
                            "error": str(exc),
                            "findings_total": 0,
                            "findings_by_status": {},
                            "findings_unparseable": 0,
                        }
                    )
    with connect(root / "ledger.sqlite") as conn:
        queue = [dict(row) for row in queue_list(conn)]
        recent_runs = [dict(row) for row in list_recent_agent_runs(conn, recent_runs_limit)]
    queue_by_repo = {row["repo"]: row for row in queue}
    for entry in targets:
        if entry.get("repo") in queue_by_repo:
            q = queue_by_repo[entry["repo"]]
            entry["queue"] = {"status": q["status"], "worker": q.get("worker")}

    doc = doctor.run_doctor(root)
    counts = {"ok": 0, "warn": 0, "fail": 0}
    for check in doc["checks"]:
        counts[check["status"]] = counts.get(check["status"], 0) + 1

    learnings = list_learnings(root, limit=5)
    totals = {
        "targets": len(targets),
        "findings": sum(t.get("findings_total", 0) for t in targets),
        "findings_by_status": {},
        "queue_queued": sum(1 for q in queue if q["status"] == "queued"),
        "queue_claimed": sum(1 for q in queue if q["status"] == "claimed"),
        "queue_done": sum(1 for q in queue if q["status"] == "done"),
        "agent_runs_recent": len(recent_runs),
        "learnings_total": len(list_learnings(root, limit=9999)),
        "doctor_ok": counts.get("ok", 0),
        "doctor_warn": counts.get("warn", 0),
        "doctor_fail": counts.get("fail", 0),
    }
    for entry in targets:
        for status, count in (entry.get("findings_by_status") or {}).items():
            totals["findings_by_status"][status] = totals["findings_by_status"].get(status, 0) + count

    return {
        "root": str(root),
        "targets": targets,
        "queue": queue,
        "recent_agent_runs": recent_runs,
        "learnings": learnings,
        "doctor": {"ok": doc["ok"], "counts": counts, "checks": doc["checks"]},
        "totals": totals,
    }


def format_dashboard_text(dash: dict) -> str:
    totals = dash["totals"]
    lines = [
        f"Workspace: {dash['root']}",
        f"Targets: {totals['targets']} · Findings: {totals['findings']} {totals['findings_by_status'] or ''}".rstrip(),
        f"Queue: queued={totals['queue_queued']} claimed={totals['queue_claimed']} done={totals['queue_done']}",
        f"Learnings: {totals['learnings_total']}",
        f"Doctor: ok={totals['doctor_ok']} warn={totals['doctor_warn']} fail={totals['doctor_fail']}",
        "",
    ]
    if dash["targets"]:
        lines.append("Targets:")
        for t in dash["targets"]:
            if t.get("error"):
                lines.append(f"  {t['slug']} ERROR {t['error']}")
                continue
            cov = t.get("card_coverage")
            cov_str = f"cards {cov['resolved']}/{cov['total']}" if cov else "no plan yet"
            q = t.get("queue")
            q_str = f" queue={q['status']}" + (f"({q['worker']})" if q and q.get("worker") else "") if q else ""
            nxt = f" next={t['next_action']}" if t.get("next_action") else ""
            lines.append(
                f"  {t['repo']:<36} stage={t['stage']:<12} findings={t['findings_total']} "
                f"{cov_str}{q_str} statuses={t['findings_by_status'] or 'none'}{nxt}"
            )
        lines.append("")
    else:
        lines.append("No targets yet — run `vidh intake add <owner/repo> ...`.")
        lines.append("")
    if dash["queue"]:
        lines.append("Audit queue:")
        for q in dash["queue"]:
            lines.append(
                f"  {q['repo']:<36} {q['status']:<8} worker={q.get('worker') or '-'} "
                f"added={q.get('added_at') or '-'} note={q.get('note') or ''}"
            )
        lines.append("")
    if dash["recent_agent_runs"]:
        lines.append("Recent agent runs:")
        for r in dash["recent_agent_runs"]:
            ingested = "yes" if r.get("ingested_at") else "no"
            lines.append(
                f"  run-{r['id']} {r['repo']} {r['role']:<13} {r['status']:<10} "
                f"exit={r.get('exit_code')} ingested={ingested} ref={r.get('task_ref')}"
            )
        lines.append("")
    if dash.get("learnings"):
        lines.append("Recent learnings:")
        for item in dash["learnings"]:
            if "raw" in item:
                lines.append(f"  - {item['raw']}")
            elif "scope" in item:
                lines.append(f"  - [{item['scope']}/{item['kind']}] {item['title']} — {item['lesson']}")
            else:
                lines.append(f"  - [{item.get('kind', 'note')}] {item['title']} — {item['lesson']}")
        lines.append("")
    if not dash["targets"] and not dash["queue"] and not dash["recent_agent_runs"]:
        pass
    return "\n".join(lines).rstrip() + "\n"


__all__ = ["build_dashboard", "format_dashboard_text", "VidhError"]
