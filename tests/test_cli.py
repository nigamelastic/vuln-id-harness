import json

import support
from typer.testing import CliRunner

from vidh import config, workflow
from vidh.cli import app
from vidh.errors import VidhError

runner = CliRunner()


def run(ws, *args):
    return runner.invoke(app, ["--workspace", str(ws), *args])


def test_full_cli_pipeline(tmp_path):
    root = tmp_path / "ws"

    r = run(root, "init")
    assert r.exit_code == 0, r.output
    assert (root / "vidh.yaml").exists()

    r = run(
        root,
        "intake",
        "add",
        support.REPO,
        "--ecosystem",
        "pypi",
        "--audit-commit",
        "a" * 40,
        "--latest-tag",
        "v1.2.3",
        "--latest-release-commit",
        "b" * 40,
        "--channel",
        "github-pvr",
        "--contact",
        "https://github.com/acme/widget/security/advisories/new",
        "--policy-url",
        "https://github.com/acme/widget/security/policy",
        "--ai-disclosure",
        "true",
    )
    assert r.exit_code == 0, r.output
    assert "acme/widget" in r.output

    r = run(root, "audit", "start", support.REPO, "--offline", "--surface", "web_sessions")
    assert r.exit_code == 0, r.output
    info = json.loads(r.output)
    assert info["applicable_cards"]

    r = run(
        root,
        "candidate",
        "new",
        support.REPO,
        "--title",
        "Sibling URL fetch bypasses the SSRF guard",
        "--class",
        "CWE-918 SSRF",
        "--component",
        "src/fetch.py:42",
        "--source",
        "card-03",
        "--summary",
        "fetch_url skips the guard.",
        "--root-cause",
        "The sibling path calls the plain HTTP client.",
    )
    assert r.exit_code == 0, r.output
    fid = r.output.strip()
    assert fid == "FIND-widget-001"

    r = run(
        root,
        "candidate",
        "advance",
        support.REPO,
        fid,
        "TRIAGED",
        "--hypothesis",
        "fetch_url skips the guard.",
        "--sink",
        "src/fetch.py:42",
    )
    assert r.exit_code == 0, r.output
    assert "TRIAGED" in r.output

    # illegal transition via CLI -> nonzero exit + message
    r = run(root, "candidate", "advance", support.REPO, fid, "FINDING")
    assert r.exit_code == 1
    assert "illegal state transition" in r.output

    support.stage_lab(root, fid)
    r = run(root, "verify", "run", support.REPO, fid)
    assert r.exit_code == 0, r.output
    vres = json.loads(r.output)
    assert vres["status"] == "REPRODUCED"
    assert "VULN-MARKER" in vres["observed"]

    nfile = tmp_path / "novelty.json"
    nfile.write_text(json.dumps(support.DEFAULT_NOVELTY), encoding="utf-8")
    r = run(root, "dup-check", support.REPO, fid, "--offline", "--results-file", str(nfile))
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["status"] == "REPRODUCED"

    patch_rel = support.stage_patch(root, fid)
    kw = support.gate_kwargs()
    gate_args = [
        "candidate",
        "gate",
        support.REPO,
        fid,
        "--real",
        kw["real"],
        "--novel",
        kw["novel"],
        "--impact",
        kw["impact"],
        "--quality",
        kw["quality"],
        "--attacker-gain",
        kw["attacker_gain"],
        "--counterevidence",
        kw["counterevidence"],
        "--confidence",
        kw["confidence"],
        "--confidence-rationale",
        kw["confidence_rationale"],
        "--severity-change",
        kw["severity_change"],
        "--cvss",
        kw["cvss"],
        "--cvss-justification",
        kw["cvss_justification"],
        "--cvss-anchors",
        kw["cvss_anchors"],
        "--cvss-checks",
        kw["cvss_checks"],
        "--verifier-verdict",
        kw["verifier_verdict"],
        "--patch",
        patch_rel,
        "--regression-result",
        "PoC fails before patch, passes after patch",
        "--disposition",
        "finding",
    ]
    r = run(root, *gate_args)
    assert r.exit_code == 0, r.output
    assert "FINDING" in r.output

    r = run(root, "report", "gen", support.REPO, fid)
    assert r.exit_code == 0, r.output
    report_path = config.resolve_target(root, support.REPO).report_dir / fid / "REPORT.md"
    assert report_path.exists()

    r = run(root, "handoff", support.REPO)
    assert r.exit_code == 0, r.output
    handoff_dir = config.resolve_target(root, support.REPO).handoff_dir / fid
    assert (handoff_dir / "REPORT.md").exists()
    assert not (handoff_dir / "SIGNED-OFF").exists()

    r = run(root, "candidate", "list", support.REPO)
    assert r.exit_code == 0 and fid in r.output
    r = run(root, "candidate", "show", support.REPO, fid)
    assert r.exit_code == 0 and "## Counterevidence" in r.output

    r = run(root, "audit", "status", support.REPO, "--json")
    assert r.exit_code == 0
    st = json.loads(r.output)
    assert st["findings_by_status"] == {"FINDING": 1}

    r = run(
        root,
        "audit",
        "card",
        support.REPO,
        "13-recent-fix-bypass-mining",
        "--result",
        "PASS",
        "--surface",
        "next param",
        "--variant",
        "htab",
        "--candidate-id",
        fid,
    )
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["result"] == "PASS"

    r = run(root, "audit", "report", support.REPO)
    assert r.exit_code == 0
    assert "AUDIT-REPORT" in r.output

    r = run(root, "brief", "render", support.REPO, "--role", "report-writer")
    assert r.exit_code == 0, r.output
    assert "Fresh-context brief" in (
        config.resolve_target(root, support.REPO).briefs_dir / "report-writer.md"
    ).read_text(encoding="utf-8")

    r = run(root, "export", "findings")
    assert r.exit_code == 0 and fid in r.output

    r = run(root, "card", "validate")
    assert r.exit_code == 0 and "13 pattern cards valid" in r.output
    r = run(root, "card", "list")
    assert r.exit_code == 0 and "13-recent-fix-bypass-mining" in r.output

    r = run(root, "safety", "check")
    assert r.exit_code == 0 and "OK" in r.output
    r = run(root, "safety", "bogus")
    assert r.exit_code == 2
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "vidh" in r.output


def test_cli_intake_refuses_missing_channel_workflow(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    try:
        workflow.intake_add(root, repo="acme/widget", channel="", contact="security@example.com")
        raise AssertionError("expected VidhError")
    except VidhError as exc:
        assert "refusing intake" in str(exc)


def test_cli_dup_check_offline_without_results_fails(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    r = run(root, "dup-check", support.REPO, fid, "--offline")
    assert r.exit_code == 1
    assert "results-file" in r.output


def test_cli_replay_command(tmp_path):
    from pathlib import Path

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "jupyterhub-1-next-url-htab"
    r = runner.invoke(app, ["--workspace", str(tmp_path / "ws"), "replay", str(fixture)])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert data["passed"] is True
