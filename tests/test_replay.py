import json
import shutil
from pathlib import Path

import pytest

from vidh import config
from vidh.errors import VidhError
from vidh.replay import run_replay

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


FIXTURE_CASES = [
    ("jupyterhub-1-next-url-htab", "jupyterhub", "FINDING", "GHSA-9fxc-85w6-756f"),
    ("ragflow-2-scored-switch-ssrf", "ragflow", "FINDING", "GHSA-5ppm-68pm-5jvw"),
    ("authentik-1-proxy-header-spoofing", "authentik", "FINDING", "GHSA-85w3-whqc-8x95"),
    ("comfyui-1-dataset-prefix-traversal", "comfyui", "FINDING", "GHSA-fv5w-wpwg-gfw5"),
    ("label-studio-1-task-password-disclosure", "label-studio", "FINDING", "GHSA-64rx-jqvf-c955"),
    ("sglang-2-magi2-pickle-rce", "sglang", "FINDING", "GHSA-4h34-5pgw-wqp4"),
    ("khoj-2-magic-link-login-csrf", "khoj", "FINDING", "GHSA-qrxf-5rc8-pmwh"),
    ("invokeai-1-private-style-preset-idor", "invokeai", "FINDING", "GHSA-qqgq-3rm6-vf82"),
    ("label-studio-3-asyncpage-upload-xss", "label-studio", "FINDING", "GHSA-8gp2-rp6f-gcp5"),
    ("pypdf-1-xform-budget-amplification", "pypdf", "FINDING", "GHSA-f8v9-9gm3-ffp2"),
    ("ragflow-1-exesql-dsn-injection", "ragflow", "FINDING", "GHSA-8jjx-7959-p6jq"),
]


@pytest.mark.parametrize("fixture_name,slug,expected_status,expected_advisory", FIXTURE_CASES)
def test_replay_fixture_end_to_end(tmp_path, fixture_name, slug, expected_status, expected_advisory):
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
    tdir = ws / "workspaces" / slug
    finding_id = res["finding_id"]
    finding_text = (tdir / "findings" / f"{finding_id}.md").read_text(encoding="utf-8")
    assert "status: FINDING" in finding_text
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
    # Fixture carries the matching advisory reference in expected metadata
    fx = json.loads((FIXTURES / fixture_name / "fixture.json").read_text(encoding="utf-8"))
    assert fx["expected"]["advisory"] == expected_advisory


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


def test_at_least_eight_fixtures_cover_six_classes():
    fixture_dirs = sorted(p for p in FIXTURES.iterdir() if p.is_dir() and (p / "fixture.json").exists())
    assert len(fixture_dirs) >= 11
    classes: set[str] = set()
    for fdir in fixture_dirs:
        fx = json.loads((fdir / "fixture.json").read_text(encoding="utf-8"))
        assert (fdir / fx["patch_file"]).is_file(), fdir.name
        assert (fdir / fx["poc_dir"]).is_dir(), fdir.name
        assert fx["expected"]["report_sections"] == 10
        assert fx["expected"]["status"] == "FINDING"
        # First CWE token is the primary class
        first = fx["candidate"]["class"].split()[0].strip(";,.")
        assert first.startswith("CWE-")
        classes.add(first)
    assert len(classes) >= 10, sorted(classes)
    # Phase 4 class checklist: authz/IDOR, SSRF, XSS, deserialization, secrets, amplified DoS,
    # OAuth/CSRF, parser differential (secondary CWE-88 on a fixture), path traversal, open redirect.
    for required in ("CWE-639", "CWE-918", "CWE-79", "CWE-502", "CWE-200", "CWE-400", "CWE-352", "CWE-22", "CWE-601"):
        assert required in classes, required
    assert any("CWE-88" in fx["candidate"]["class"] for fx in fixture_metas(fixture_dirs))
    assert config.init_workspace  # ensure imported


def fixture_metas(fixture_dirs):
    return [json.loads((fdir / "fixture.json").read_text(encoding="utf-8")) for fdir in fixture_dirs]
