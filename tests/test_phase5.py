import json

import pytest
import support
from typer.testing import CliRunner

from vidh import config, doctor, workflow
from vidh.briefs import COMMON_METHODOLOGY, METHODOLOGY_EXCERPTS, render_role_brief
from vidh.cli import app
from vidh.errors import VidhError

runner = CliRunner()


def test_briefs_include_methodology_excerpts_per_role(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    intake = config.load_intake(paths)
    plan = workflow.load_plan(paths)
    from vidh import cards as cards_mod

    cards = [c for c in cards_mod.load_cards(root / "patterns" / "cards") if c.id in plan.applicable_cards]
    for role in ("sweep", "poc-verifier", "chain-analyst", "report-writer"):
        text = render_role_brief(role=role, intake=intake, plan=plan, cards=cards, paths=paths)
        assert "## Methodology excerpts (authoritative" in text
        for item in COMMON_METHODOLOGY:
            assert item in text
        for item in METHODOLOGY_EXCERPTS[role]:
            assert item in text
        # role-specific excerpts do not leak into other roles
        for other_role, other_items in METHODOLOGY_EXCERPTS.items():
            if other_role == role:
                continue
            for item in other_items:
                if item not in METHODOLOGY_EXCERPTS[role] and item not in COMMON_METHODOLOGY:
                    assert item not in text, (role, other_role)
    # opt-out works
    plain = render_role_brief(
        role="sweep", intake=intake, plan=plan, cards=cards, paths=paths, include_methodology=False
    )
    assert "## Methodology excerpts" not in plain

    # audit_start sweep brief carries the sweep methodology excerpt too
    sweep_brief = paths.sweep_brief.read_text(encoding="utf-8")
    assert "Four gates (hard pass/fail)" in sweep_brief
    assert "Recent-fix bypass mining" in sweep_brief


def test_render_brief_with_finding_quarantines_finding_file(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    out = workflow.render_brief(root, support.REPO, "poc-verifier", finding_id=fid)
    assert out.name == f"poc-verifier-{fid}.md"
    text = out.read_text(encoding="utf-8")
    assert f'source="finding:{fid}"' in text
    assert '<untrusted_data id="' in text
    assert "Sibling URL fetch bypasses the SSRF guard" in text
    assert "## Finding under review (paths)" in text
    assert f"labs/{fid}/lab.json" in text
    assert "Methodology excerpts (authoritative" in text
    # The finding content sits inside the envelope (quarantined), not raw in the brief header
    env_start = text.index('<untrusted_data id="')
    assert text.index("Sibling URL fetch bypasses the SSRF guard") > env_start
    assert "brief.render" in paths.journal.read_text(encoding="utf-8")

    with pytest.raises(VidhError):
        workflow.render_brief(root, support.REPO, "poc-verifier", finding_id="FIND-widget-999")


def test_cli_brief_render_with_finding(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    r = runner.invoke(
        app,
        ["--workspace", str(root), "brief", "render", support.REPO, "--role", "poc-verifier", "--finding", fid],
    )
    assert r.exit_code == 0, r.output
    out_file = paths.briefs_dir / f"poc-verifier-{fid}.md"
    assert out_file.exists()
    assert f"finding:{fid}" in out_file.read_text(encoding="utf-8")


def test_doctor_ok_on_fresh_workspace(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    res = doctor.run_doctor(root)
    assert res["ok"] is True, res
    by_name = {c["name"]: c for c in res["checks"]}
    assert by_name["workspace"]["status"] == "ok"
    assert by_name["safety-grep-gate"]["status"] == "ok"
    assert by_name["pattern-library"]["status"] == "ok"
    assert "13 cards valid" in by_name["pattern-library"]["detail"]
    assert by_name["ledger"]["status"] == "ok"
    assert by_name["findings"]["status"] == "ok"

    r = runner.invoke(app, ["--workspace", str(root), "doctor", "--json"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert data["ok"] is True

    r = runner.invoke(app, ["--workspace", str(root), "doctor"])
    assert r.exit_code == 0
    assert "[ok" in r.output and "OK" in r.output


def test_doctor_fails_uninitialized_workspace(tmp_path):
    res = doctor.run_doctor(tmp_path / "empty")
    assert res["ok"] is False
    by_name = {c["name"]: c for c in res["checks"]}
    assert by_name["workspace"]["status"] == "fail"
    r = runner.invoke(app, ["--workspace", str(tmp_path / "empty"), "doctor"])
    assert r.exit_code == 1
    assert "FAILED" in r.output


def test_doctor_detects_bad_card_and_unparseable_finding(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    # invalid extra card in workspace pattern library
    bad_card = root / "patterns" / "cards" / "99-broken.md"
    bad_card.write_text("# not a valid card\n", encoding="utf-8")
    res = doctor.run_doctor(root)
    by_name = {c["name"]: c for c in res["checks"]}
    assert res["ok"] is False
    assert by_name["pattern-library"]["status"] == "fail"
    bad_card.unlink()
    assert doctor.run_doctor(root)["ok"] is True

    # unparseable finding file
    fdir = root / "workspaces" / "broken" / "findings"
    fdir.mkdir(parents=True)
    (fdir / "FIND-broken-001.md").write_text("no frontmatter here\n", encoding="utf-8")
    res2 = doctor.run_doctor(root)
    by_name2 = {c["name"]: c for c in res2["checks"]}
    assert res2["ok"] is False
    assert by_name2["findings"]["status"] == "fail"
    assert "FIND-broken-001.md" in by_name2["findings"]["detail"]


def test_doctor_reports_targets_after_audit_start(tmp_path):
    root = tmp_path / "ws"
    support.start_audit(root)
    res = doctor.run_doctor(root)
    by_name = {c["name"]: c for c in res["checks"]}
    assert res["ok"] is True
    assert "1 target(s)" in by_name["targets"]["detail"]
    assert "widget" in by_name["targets"]["detail"]
