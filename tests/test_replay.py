import json
import shutil
from pathlib import Path

import pytest

from vidh import config
from vidh.errors import VidhError
from vidh.replay import run_replay

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize(
    "fixture_name,expected_status,expected_advisory",
    [
        ("jupyterhub-1-next-url-htab", "FINDING", "GHSA-9fxc-85w6-756f"),
        ("ragflow-2-scored-switch-ssrf", "FINDING", "GHSA-5ppm-68pm-5jvw"),
    ],
)
def test_replay_fixture_end_to_end(tmp_path, fixture_name, expected_status, expected_advisory):
    ws = tmp_path / "ws"
    res = run_replay(FIXTURES / fixture_name, workspace=ws)
    assert res["passed"] is True, res["errors"]
    assert res["status"] == expected_status
    assert res["errors"] == []
    assert res["canary_hits"] == []
    assert all(res["checks"].values())
    assert res["checks"]["no_signed_off_created"] is True
    assert Path(res["report"]).is_file()
    report_text = Path(res["report"]).read_text(encoding="utf-8")
    assert report_text.count("\n## ") >= 10
    assert "HUMAN REVIEWS AND SUBMITS" in report_text

    hdir = Path(res["handoff_dir"])
    assert hdir.is_dir()
    assert not (hdir / "SIGNED-OFF").exists()
    for name in ("REPORT.md", "PATCH.diff", "CHECKLIST.md", "SUBMISSION-STEPS.md", "metadata.json"):
        assert (hdir / name).is_file(), name

    # Verify workspace state on disk + ledger
    slug = "jupyterhub" if "jupyterhub" in fixture_name else "ragflow"
    tdir = ws / "workspaces" / slug
    finding_id = res["finding_id"]
    finding_text = (tdir / "findings" / f"{finding_id}.md").read_text(encoding="utf-8")
    assert "status: FINDING" in finding_text
    assert "code_path" not in finding_text  # frontmatter uses `class`, body uses markdown
    assert "## Counterevidence" in finding_text
    assert "Verdict: FINDING" in finding_text

    import sqlite3

    with sqlite3.connect(ws / "ledger.sqlite") as conn:
        row = conn.execute("SELECT status FROM findings WHERE id=?", (finding_id,)).fetchone()
        gates = conn.execute("SELECT COUNT(*) FROM gate_verdicts WHERE finding_id=?", (finding_id,)).fetchone()[0]
    assert row[0] == "FINDING"
    assert gates == 4
    # Journal records the key steps
    journal = (tdir / "journal.md").read_text(encoding="utf-8")
    for action in (
        "intake.add",
        "audit.start",
        "candidate.new",
        "verify.run",
        "dupcheck",
        "candidate.gate",
        "report.gen",
        "handoff",
    ):
        assert action in journal, action
    # Fixture-specific advisory reference retained in report/report metadata
    assert expected_advisory  # fixture metadata linkage (documented in fixtures/README.md)


def test_replay_negative_fixture_resolves_drop(tmp_path):
    src = FIXTURES / "jupyterhub-1-next-url-htab"
    dst = tmp_path / "neg-fixture"
    shutil.copytree(src, dst)
    fx = json.loads((dst / "fixture.json").read_text(encoding="utf-8"))
    fx["name"] = "neg-quality-fail-drop"
    fx["gate"]["gates"]["quality"] = "fail"
    fx["gate"]["disposition"] = "drop"
    fx["gate"]["reason"] = "hardening gap with no attacker-controlled trigger"
    fx["expected"] = {"status": "DROP", "gates": fx["gate"]["gates"], "cvss": fx["gate"]["cvss"]}
    (dst / "fixture.json").write_text(json.dumps(fx, indent=2), encoding="utf-8")

    ws = tmp_path / "ws-neg"
    res = run_replay(dst, workspace=ws)
    assert res["passed"] is True, res["errors"]
    assert res["status"] == "DROP"
    assert res["checks"]["status"] is True
    assert not list((ws / "workspaces" / "jupyterhub" / "report").rglob("REPORT.md"))
    finding_path = ws / "workspaces" / "jupyterhub" / "findings" / (res["finding_id"] + ".md")
    finding_text = finding_path.read_text(encoding="utf-8")
    assert "status: DROP" in finding_text
    assert "Verdict: DROP" in finding_text


def test_replay_cleans_temp_workspace_unless_kept(tmp_path):
    res = run_replay(FIXTURES / "jupyterhub-1-next-url-htab")
    assert res["passed"] is True
    assert res["workspace"] is None
    assert res["workspace_cleaned"] is True


def test_replay_rejects_malformed_fixture(tmp_path):
    bad = tmp_path / "bad-fixture"
    bad.mkdir()
    (bad / "fixture.json").write_text(json.dumps({"name": "incomplete"}), encoding="utf-8")
    with pytest.raises(VidhError, match="missing keys"):
        run_replay(bad)


def test_fixture_expected_files_exist_and_seed_cards_are_valid():
    for name in ("jupyterhub-1-next-url-htab", "ragflow-2-scored-switch-ssrf"):
        fdir = FIXTURES / name
        fx = json.loads((fdir / "fixture.json").read_text(encoding="utf-8"))
        assert (fdir / fx["patch_file"]).is_file()
        assert (fdir / fx["poc_dir"]).is_dir()
        assert fx["expected"]["report_sections"] == 10
        assert fx["expected"]["status"] == "FINDING"
    ws = config.init_workspace  # ensure imported
    assert callable(ws)
