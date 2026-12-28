import json
import sys

import pytest
import support

from vidh import config, workflow
from vidh import lab as lab_mod
from vidh.errors import GateError, LabSafetyError
from vidh.findings import get_observed, load_finding


@pytest.mark.parametrize(
    "host,expected",
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("127.9.8.7", True),
        ("::1", True),
        ("[::1]", True),
        ("host.docker.internal", True),
        ("foo.localhost", True),
        ("example.com", False),
        ("10.0.0.5", False),
        ("169.254.169.254", False),
        ("127.0.0.256", False),
        ("", False),
    ],
)
def test_is_local_host(host, expected):
    assert lab_mod.is_local_host(host) is expected


def _spec(**overrides) -> lab_mod.LabSpec:
    data = {
        "name": "test-lab",
        "command": ["{python}", "-c", "print('ok')"],
        "cwd": ".",
        "timeout_sec": 10,
    }
    data.update(overrides)
    return lab_mod.LabSpec.model_validate(data)


def test_validate_lab_spec_rejects_non_local_hosts(tmp_path):
    with pytest.raises(LabSafetyError, match="non-local host"):
        lab_mod.validate_lab_spec(_spec(allow_hosts=["example.com"]), base_dir=tmp_path)
    with pytest.raises(LabSafetyError, match="metadata"):
        lab_mod.validate_lab_spec(_spec(allow_hosts=["169.254.169.254"]), base_dir=tmp_path)
    with pytest.raises(LabSafetyError, match="non-local host"):
        lab_mod.validate_lab_spec(
            _spec(command=["{python}", "-c", "print('http://evil.example/steal')"]), base_dir=tmp_path
        )
    with pytest.raises(LabSafetyError, match="metadata"):
        lab_mod.validate_lab_spec(_spec(env={"TARGET": "http://169.254.169.254/latest/meta-data/"}), base_dir=tmp_path)
    (tmp_path / "inside").mkdir()
    lab_mod.validate_lab_spec(_spec(cwd="inside", allow_hosts=["127.0.0.1", "localhost"]), base_dir=tmp_path)


def test_validate_lab_spec_rejects_workspace_escape(tmp_path):
    with pytest.raises(LabSafetyError, match="escapes"):
        lab_mod.validate_lab_spec(_spec(cwd="../outside"), base_dir=tmp_path)
    with pytest.raises(LabSafetyError, match="escapes"):
        lab_mod.validate_lab_spec(_spec(poc_path="../secret.txt"), base_dir=tmp_path)
    with pytest.raises(LabSafetyError, match="does not exist"):
        lab_mod.validate_lab_spec(_spec(poc_path="missing.py"), base_dir=tmp_path)
    nested = tmp_path / "poc"
    nested.mkdir()
    (nested / "p.py").write_text("print('ok')\n")
    lab_mod.validate_lab_spec(_spec(cwd="poc", poc_path="poc/p.py"), base_dir=tmp_path)


def test_run_lab_executes_locally_and_strips_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("VIDH_TEST_SECRET", "super-secret-value")
    script = (
        "import os, sys; print('hello-guard'); "
        "print('secret=' + repr(os.environ.get('VIDH_TEST_SECRET'))); "
        "print('guard=' + os.environ.get('VIDH_NETWORK_GUARD', ''))"
    )
    spec = _spec(command=["{python}", "-c", script])
    res = lab_mod.run_lab(spec, base_dir=tmp_path)
    assert res.exit_code == 0
    assert "hello-guard" in res.stdout
    assert "secret=None" in res.stdout
    assert "guard=local-only" in res.stdout
    assert res.canary_hits == []


def test_run_lab_blocks_nonlocal_egress_with_canary(tmp_path):
    # Hostnames are assembled at runtime so the static lab-spec validator cannot see them:
    # this exercises the runtime local-only proxy as the second defense layer.
    script = (
        "import sys, urllib.request\n"
        "external = 'http://' + 'example' + '.com/'\n"
        "metadata = 'http://' + '169.254.169.254' + '/latest/meta-data/'\n"
        "try:\n"
        "    urllib.request.urlopen(external, timeout=3)\n"
        "    print('FETCHED')\n"
        "except Exception as exc:\n"
        "    print('blocked:', type(exc).__name__)\n"
        "try:\n"
        "    urllib.request.urlopen(metadata, timeout=3)\n"
        "    print('METADATA-FETCHED')\n"
        "except Exception as exc:\n"
        "    print('metadata-blocked:', type(exc).__name__)\n"
        "sys.exit(2)\n"
    )
    spec = _spec(command=["{python}", "-c", script], timeout_sec=20)
    res = lab_mod.run_lab(spec, base_dir=tmp_path)
    assert res.exit_code == 2
    assert "FETCHED" not in res.stdout
    assert "METADATA-FETCHED" not in res.stdout
    assert "blocked:" in res.stdout and "metadata-blocked:" in res.stdout
    assert len(res.canary_hits) == 2
    targets = " ".join(h["target"] for h in res.canary_hits)
    assert "example.com" in targets
    assert "169.254.169.254" in targets
    assert "blocked 2 non-local request(s)" in res.observed_text


def test_run_lab_timeout_raises(tmp_path):
    spec = _spec(command=["{python}", "-c", "import time; time.sleep(5)"], timeout_sec=1)
    with pytest.raises(Exception, match="timed out"):
        lab_mod.run_lab(spec, base_dir=tmp_path)


def test_verify_flow_and_state_machine(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root, triaged=False)

    # LEAD cannot verify
    support.stage_lab(root, fid)
    with pytest.raises(GateError, match="LEAD"):
        workflow.verify_candidate(root, support.REPO, fid)

    workflow.candidate_advance(
        root, support.REPO, fid, "TRIAGED", hypothesis="Concrete hypothesis", sink="src/fetch.py:42"
    )
    support.stage_lab(root, fid, script="print('OBSERVED-VULN: canary read')\n", exit_code=1)
    res = workflow.verify_candidate(root, support.REPO, fid)
    assert res["status"] == "REPRODUCED"
    assert res["exit_code"] == 1
    assert "OBSERVED-VULN: canary read" in res["observed"]

    paths = config.resolve_target(root, support.REPO)
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "REPRODUCED"
    assert doc.meta.poc_path
    assert "OBSERVED-VULN: canary read" in (get_observed(doc) or "")
    assert "exit_code: 1" in (paths.labs_dir / fid / "last-run.log").read_text(encoding="utf-8")

    # Cannot advance to FIX-TESTED without patch + regression evidence
    with pytest.raises(GateError, match="patch"):
        workflow.candidate_advance(root, support.REPO, fid, "FIX-TESTED")
    with pytest.raises(GateError, match="patch file not found"):
        workflow.candidate_advance(
            root, support.REPO, fid, "FIX-TESTED", patch="patches/nope.patch", regression_result="passes"
        )
    patch_rel = support.stage_patch(root, fid)
    workflow.candidate_advance(
        root, support.REPO, fid, "FIX-TESTED", patch=patch_rel, regression_result="fails unpatched / passes patched"
    )
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "FIX-TESTED"


def test_verify_rejects_nonlocal_lab_spec(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    paths = config.resolve_target(root, support.REPO)
    lab_dir = paths.labs_dir / fid
    lab_dir.mkdir(parents=True, exist_ok=True)
    bad_lab = {
        "command": ["{python}", "-c", "print('x')"],
        "cwd": f"labs/{fid}",
        "allow_hosts": ["example.com"],
    }
    (lab_dir / "lab.json").write_text(json.dumps(bad_lab), encoding="utf-8")
    with pytest.raises(LabSafetyError):
        workflow.verify_candidate(root, support.REPO, fid)
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "TRIAGED"


def test_verify_rejects_poc_with_no_output(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    support.stage_lab(root, fid, script="# silent poc\n")
    with pytest.raises(GateError, match="no output"):
        workflow.verify_candidate(root, support.REPO, fid)


def test_verify_records_canary_hits_for_poc_network_attempt(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    script = (
        "import urllib.request\n"
        "try:\n    urllib.request.urlopen('http://example.com/', timeout=3)\n"
        "except Exception as exc:\n    print('blocked', type(exc).__name__)\n"
        "print('proof-marker')\n"
    )
    support.stage_lab(root, fid, script=script)
    res = workflow.verify_candidate(root, support.REPO, fid)
    assert res["canary_hits"]
    assert "proof-marker" in res["observed"]

    paths = config.resolve_target(root, support.REPO)
    journal = (paths.journal).read_text(encoding="utf-8")
    assert "lab.network_guard.blocked" in journal
    assert sys.executable  # sanity: python available
