import json
import re
import sys
from pathlib import Path

import support
from typer.testing import CliRunner

from vidh import config, workflow
from vidh.agents import AgentBudget, AgentResult
from vidh.cli import app
from vidh.findings import load_finding

runner = CliRunner()


def _block(obj: dict) -> str:
    return "Working.\n\n```json vidh-result\n" + json.dumps(obj, indent=2) + "\n```\n"


def _sweep_result() -> dict:
    return {
        "kind": "sweep",
        "hypotheses": [{"title": "SSRF in fetch_url", "source": "card-03", "status": "open", "notes": ""}],
        "candidates": [
            {
                "ref": "C1",
                "title": "fetch_url skips the SSRF guard",
                "class": "CWE-918 SSRF",
                "component": "src/fetch.py:42",
                "source": "card-03",
                "summary": "fetch_url accepts a user URL and calls the plain HTTP client.",
                "preconditions": "low-priv user, default config",
                "root_cause": "guard only on sibling path",
                "attacker_gain": "SSRF to internal metadata endpoints",
                "bypass": False,
            },
            {
                "ref": "C2",
                "title": "Lead without summary",
                "class": "CWE-22 Path Traversal",
                "component": "src/archive.py:10",
                "source": "card-05",
            },
        ],
        "card_outcomes": [
            {
                "card": "03-ssrf-egress-redirects",
                "result": "PASS",
                "surfaces": ["fetch_url"],
                "variants": ["redirect"],
                "candidate_refs": ["C1"],
            }
        ],
        "notes": "sweep stub",
    }


class RoleDispatchBackend:
    """Fake host agent: sweep returns fixed result; verifier parses finding id from brief."""

    def __init__(self, *, sweep_exit: int = 0, verdict: str = "confirmed", reproduces: bool = True) -> None:
        self.sweep_exit = sweep_exit
        self.verdict = verdict
        self.reproduces = reproduces
        self.calls: list[str] = []

    def spawn(self, brief: str, *, role: str, timeout_sec: int = 600) -> AgentResult:
        self.calls.append(role)
        if role == "sweep":
            return AgentResult(exit_code=self.sweep_exit, stdout=_block(_sweep_result()), stderr="", duration_sec=0.01)
        if role == "poc-verifier":
            m = re.search(r"Finding file: `findings/(FIND-[A-Za-z0-9._-]+)\.md`", brief)
            fid = m.group(1) if m else re.search(r"id: (FIND-[A-Za-z0-9._-]+)", brief).group(1)  # type: ignore[union-attr]
            obj = {
                "kind": "verifier",
                "finding_id": fid,
                "verdict": self.verdict,
                "reproduces": self.reproduces,
                "control_safe": True,
                "notes": f"Re-ran local PoC from fresh context for {fid}.",
            }
            return AgentResult(exit_code=0, stdout=_block(obj), stderr="", duration_sec=0.01)
        if role == "report-writer":
            ids = re.findall(r"FIND-[a-z0-9]+-\d{3}", brief)
            obj = {"kind": "report", "finding_ids": sorted(set(ids))[:1], "notes": "reviewed"}
            return AgentResult(exit_code=0, stdout=_block(obj), stderr="", duration_sec=0.01)
        return AgentResult(exit_code=0, stdout="", stderr="", duration_sec=0.01)


def test_pipeline_sweep_only_creates_candidates(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    backend = RoleDispatchBackend()
    res = workflow.run_agent_pipeline(
        root, support.REPO, backend=backend, budget=AgentBudget(max_wall_sec=30), do_verify=False
    )
    assert res["aborted"] is False
    assert res["errors"] == []
    assert res["sweep"]["status"] == "completed"
    assert [c["id"] for c in res["candidates"]] == ["FIND-widget-001", "FIND-widget-002"]
    assert res["candidates"][0]["status_before"] == "TRIAGED"
    assert res["candidates"][0]["status_final"] == "TRIAGED"
    assert res["candidates"][1]["status_final"] == "LEAD"
    assert backend.calls == ["sweep"]
    runs = workflow.list_agent_runs_for_target(root, support.REPO)
    assert len(runs) == 1 and runs[0]["ingested_at"] is not None
    assert "agent.pipeline" in paths.journal.read_text(encoding="utf-8")


def test_pipeline_verify_runs_lab_and_verifier(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    # Pre-stage lab for the first candidate the sweep will create (FIND-widget-001).
    support.stage_lab(root, "FIND-widget-001")
    backend = RoleDispatchBackend()
    res = workflow.run_agent_pipeline(
        root, support.REPO, backend=backend, budget=AgentBudget(max_wall_sec=30), do_verify=True
    )
    assert res["aborted"] is False, res
    c1, c2 = res["candidates"]
    assert c1["verify"]["exit_code"] == 0
    assert c1["status_after_verify"] == "REPRODUCED"
    assert c1["verifier_status"] == "completed"
    assert c1["verdict"] == "confirmed"
    assert c1["status_final"] == "REPRODUCED"  # pipeline never advances past REPRODUCED itself
    # C2 stays LEAD (no summary, no lab): verify skipped/error recorded, no verifier run
    assert c2["status_final"] == "LEAD"
    assert "verifier_run_id" not in c2
    assert backend.calls == ["sweep", "poc-verifier"]

    doc = load_finding(paths.findings_dir / "FIND-widget-001.md")
    assert doc.meta.status == "REPRODUCED"
    assert doc.meta.verifier_verdict and "confirmed" in doc.meta.verifier_verdict
    assert doc.meta.poc_path
    runs = workflow.list_agent_runs_for_target(root, support.REPO)
    assert [r["role"] for r in runs] == ["sweep", "poc-verifier"]
    assert all(r["ingested_at"] is not None for r in runs)


def test_pipeline_verifier_denied_is_recorded(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    support.stage_lab(root, "FIND-widget-001")
    backend = RoleDispatchBackend(verdict="denied", reproduces=False)
    res = workflow.run_agent_pipeline(
        root, support.REPO, backend=backend, budget=AgentBudget(max_wall_sec=30), do_verify=True
    )
    assert res["candidates"][0]["verdict"] == "denied"
    doc = load_finding(paths.findings_dir / "FIND-widget-001.md")
    assert "denied" in doc.meta.verifier_verdict
    assert doc.meta.status == "REPRODUCED"


def test_pipeline_aborts_when_sweep_fails(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    backend = RoleDispatchBackend(sweep_exit=3)
    res = workflow.run_agent_pipeline(
        root, support.REPO, backend=backend, budget=AgentBudget(max_wall_sec=30), do_verify=True
    )
    assert res["aborted"] is True
    assert res["sweep"]["status"] == "failed"
    assert res["candidates"] == []
    assert res["errors"]
    assert list(paths.findings_dir.glob("FIND-*.md")) == []
    assert backend.calls == ["sweep"]


def test_pipeline_report_skipped_without_findings(tmp_path):
    root = tmp_path / "ws"
    support.start_audit(root)
    support.stage_lab(root, "FIND-widget-001")
    backend = RoleDispatchBackend()
    res = workflow.run_agent_pipeline(
        root,
        support.REPO,
        backend=backend,
        budget=AgentBudget(max_wall_sec=30),
        do_verify=True,
        do_report=True,
    )
    assert res["report"]["skipped"] == "no FINDING candidates to report"
    assert backend.calls == ["sweep", "poc-verifier"]  # no report-writer task spawned


def test_cli_agent_pipeline_end_to_end(tmp_path):
    root = tmp_path / "ws"
    assert runner.invoke(app, ["--workspace", str(root), "init"]).exit_code == 0
    support.add_target(root)
    r = runner.invoke(
        app, ["--workspace", str(root), "audit", "start", support.REPO, "--offline", "--surface", "web_sessions"]
    )
    assert r.exit_code == 0, r.output
    support.stage_lab(root, "FIND-widget-001")

    stub = tmp_path / "pipeline_stub.py"
    sweep = _sweep_result()
    stub.write_text(
        "import json, re, sys\n"
        "brief = sys.stdin.read()\n"
        f"sweep_result = {sweep!r}\n"
        "if brief.startswith('# poc-verifier brief'):\n"
        "    m = re.search(r'Finding file: `findings/(FIND-[A-Za-z0-9._-]+)\\.md`', brief)\n"
        "    fid = m.group(1)\n"
        "    obj = {'kind':'verifier','finding_id':fid,'verdict':'confirmed','reproduces':True,\n"
        "           'control_safe':True,'notes':'CLI stub re-ran PoC for '+fid}\n"
        "else:\n"
        "    obj = sweep_result\n"
        "print('stub role ok')\n"
        "print('```json vidh-result')\n"
        "print(json.dumps(obj))\n"
        "print('```')\n",
        encoding="utf-8",
    )
    r = runner.invoke(
        app,
        [
            "--workspace",
            str(root),
            "agent",
            "pipeline",
            support.REPO,
            "--backend-cmd",
            f"{sys.executable} {stub}",
            "--timeout",
            "30",
            "--verify",
        ],
    )
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["aborted"] is False and out["errors"] == []
    assert out["candidates"][0]["verdict"] == "confirmed"
    paths = config.resolve_target(root, support.REPO)
    doc = load_finding(paths.findings_dir / "FIND-widget-001.md")
    assert doc.meta.status == "REPRODUCED"
    assert "confirmed" in doc.meta.verifier_verdict

    # failing sweep via CLI exits non-zero but still prints the JSON summary
    bad_stub = tmp_path / "bad_stub.py"
    bad_stub.write_text("import sys\nsys.stdin.read()\nsys.exit(5)\n", encoding="utf-8")
    r2 = runner.invoke(
        app,
        [
            "--workspace",
            str(root),
            "agent",
            "pipeline",
            support.REPO,
            "--backend-cmd",
            f"{sys.executable} {bad_stub}",
            "--timeout",
            "30",
        ],
    )
    assert r2.exit_code == 1
    assert json.loads(r2.output)["aborted"] is True
    assert Path(r2.output) is not None
