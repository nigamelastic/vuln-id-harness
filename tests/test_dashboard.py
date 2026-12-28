import json
import sys
from pathlib import Path

import support
from typer.testing import CliRunner

from vidh import config, dashboard, workflow
from vidh.agents import AgentBudget, SubprocessBackend
from vidh.cli import app
from vidh.findings import load_finding

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[1]
STUB_AGENT = REPO_ROOT / "examples" / "stub-agent.py"


def test_dashboard_empty_workspace(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    dash = dashboard.build_dashboard(root)
    assert dash["totals"]["targets"] == 0
    assert dash["totals"]["findings"] == 0
    assert dash["queue"] == []
    assert dash["recent_agent_runs"] == []
    assert dash["totals"]["doctor_fail"] == 0
    text = dashboard.format_dashboard_text(dash)
    assert "No targets yet" in text
    assert "Targets: 0" in text


def test_dashboard_with_audited_and_intake_only_targets(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    # audited target: full pipeline state
    support.start_audit(root, repo="acme/widget")
    support.make_finding(root)
    workflow.audit_queue_add(root, "acme/widget")
    workflow.audit_queue_add(root, "acme/queued-only")
    support.add_target(root, repo="acme/intake-only")

    dash = dashboard.build_dashboard(root)
    # queued-only has no intake/workspace yet, so it appears in the queue but not as a target
    assert dash["totals"]["targets"] == 2
    assert "acme/queued-only" in {q["repo"] for q in dash["queue"]}
    assert dash["totals"]["findings"] == 1
    assert dash["totals"]["findings_by_status"] == {"FINDING": 1}
    by_repo = {t["repo"]: t for t in dash["targets"]}
    assert by_repo["acme/widget"]["stage"] == "running"
    assert by_repo["acme/widget"]["card_coverage"]["total"] == 13
    assert by_repo["acme/widget"]["queue"]["status"] == "queued"
    assert by_repo["acme/intake-only"]["stage"] == "intake-only"
    assert by_repo["acme/intake-only"]["card_coverage"] is None
    assert dash["totals"]["queue_queued"] == 2
    assert dash["totals"]["doctor_fail"] == 0

    text = dashboard.format_dashboard_text(dash)
    assert "acme/widget" in text
    assert "stage=running" in text
    assert "cards " in text
    assert "Audit queue:" in text


def test_dashboard_cli_text_and_json(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    _ = support.new_candidate(root)
    r = runner.invoke(app, ["--workspace", str(root), "dashboard"])
    assert r.exit_code == 0, r.output
    assert "acme/widget" in r.output
    assert "Workspace:" in r.output

    rj = runner.invoke(app, ["--workspace", str(root), "dashboard", "--json"])
    assert rj.exit_code == 0
    data = json.loads(rj.output)
    assert data["totals"]["targets"] == 1
    assert data["targets"][0]["findings_by_status"] == {"TRIAGED": 1}

    # uninitialized workspace -> clean failure
    bad = tmp_path / "nope"
    r2 = runner.invoke(app, ["--workspace", str(bad), "dashboard"])
    assert r2.exit_code == 1
    assert "not initialized" in r2.output


def test_dashboard_recent_agent_runs_show_ingested(tmp_path):
    root = tmp_path / "ws"
    support.start_audit(root)
    support.stage_lab(root, "FIND-widget-001")
    backend = SubprocessBackend([sys.executable, str(STUB_AGENT)])
    res = workflow.run_agent_pipeline(
        root,
        support.REPO,
        backend=backend,
        budget=AgentBudget(max_wall_sec=60),
        do_verify=True,
    )
    assert res["aborted"] is False, res
    assert res["candidates"][0]["verdict"] == "confirmed"

    dash = dashboard.build_dashboard(root)
    assert dash["totals"]["agent_runs_recent"] == 2
    recents = dash["recent_agent_runs"]
    assert {r["role"] for r in recents} == {"sweep", "poc-verifier"}
    assert all(r["ingested_at"] for r in recents)
    text = dashboard.format_dashboard_text(dash)
    assert "Recent agent runs:" in text
    assert "ingested=yes" in text

    doc = load_finding(
        dash["targets"][0]["slug"] and config.resolve_target(root, support.REPO).findings_dir / "FIND-widget-001.md"
    )
    assert doc.meta.status == "REPRODUCED"
    assert "confirmed" in doc.meta.verifier_verdict


def test_stub_agent_pipeline_cli(tmp_path):
    root = tmp_path / "ws"
    assert runner.invoke(app, ["--workspace", str(root), "init"]).exit_code == 0
    support.add_target(root)
    assert (
        runner.invoke(
            app, ["--workspace", str(root), "audit", "start", support.REPO, "--offline", "--surface", "web_sessions"]
        ).exit_code
        == 0
    )
    support.stage_lab(root, "FIND-widget-001")
    r = runner.invoke(
        app,
        [
            "--workspace",
            str(root),
            "agent",
            "pipeline",
            support.REPO,
            "--backend-cmd",
            f"{sys.executable} {STUB_AGENT}",
            "--verify",
            "--timeout",
            "60",
        ],
    )
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["candidates"][0]["verdict"] == "confirmed"
    assert out["candidates"][0]["verify"]["exit_code"] == 0


def test_shell_completion_options_present():
    from typer.main import get_command

    cmd = get_command(app)
    param_names = {p.name for p in cmd.params}
    assert "install_completion" in param_names
    assert "show_completion" in param_names
    # --help still works in a clean env
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0
    v = runner.invoke(app, ["--version"])
    assert v.exit_code == 0 and "vidh" in v.output
