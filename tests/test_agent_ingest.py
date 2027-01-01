import json
import sys

import pytest
import support
from typer.testing import CliRunner

from vidh import agent_ingest, config, workflow
from vidh.agents import AgentBudget, AgentResult
from vidh.briefs import OUTPUT_CONTRACTS, render_role_brief
from vidh.cli import app
from vidh.errors import GateError, VidhError
from vidh.findings import load_finding
from vidh.ledger import init_db

runner = CliRunner()


def _block(obj: dict) -> str:
    return "Some reasoning first.\n\n```json vidh-result\n" + json.dumps(obj, indent=2) + "\n```\n"


class _ScriptedBackend:
    def __init__(self, stdout: str, exit_code: int = 0) -> None:
        self.stdout = stdout
        self.exit_code = exit_code
        self.brief = ""

    def spawn(self, brief: str, *, role: str, timeout_sec: int = 600) -> AgentResult:
        self.brief = brief
        return AgentResult(exit_code=self.exit_code, stdout=self.stdout, stderr="", duration_sec=0.01)


SWEEP_RESULT = {
    "kind": "sweep",
    "hypotheses": [
        {
            "id": "H-01",
            "title": "Updated H-01: SSRF in fetch_url",
            "source": "card-03",
            "status": "open",
            "notes": "sweep",
        },
        {"title": "Fresh hypothesis about archive extraction", "source": "card-05", "status": "open", "notes": "fresh"},
    ],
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
            "title": "Candidate without summary stays LEAD",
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
            "reason": "",
            "candidate_refs": ["C1"],
        },
        {"card": "01-authn-session-identity", "result": "SKIP", "reason": "no session surface in scope"},
        {"card": "05-file-path-archive-upload", "result": "FAIL", "surfaces": ["archive extract"]},
    ],
    "notes": "Sweep done.",
}


def test_extract_result_block_rules():
    assert agent_ingest.extract_result_block('x\n```json vidh-result\n{"a": 1}\n```\n') == '{"a": 1}'
    # last block wins
    two = '```json vidh-result\n{"a": 1}\n```\n```json vidh-result\n{"b": 2}\n```'
    assert agent_ingest.extract_result_block(two) == '{"b": 2}'
    # plain json block without the tag is ignored
    with pytest.raises(VidhError, match="no ```json vidh-result"):
        agent_ingest.extract_result_block('```json\n{"a": 1}\n```')
    with pytest.raises(VidhError, match="no ```json vidh-result"):
        agent_ingest.extract_result_block("")
    with pytest.raises(VidhError, match="empty"):
        agent_ingest.extract_result_block("```json vidh-result\n<block>\n```")


def test_parse_agent_result_validation():
    parsed = agent_ingest.parse_agent_result(
        "poc-verifier",
        _block(
            {
                "kind": "verifier",
                "finding_id": "FIND-widget-001",
                "verdict": "confirmed",
                "reproduces": True,
                "notes": "ok",
            }
        ),
    )
    assert parsed.finding_id == "FIND-widget-001" and parsed.verdict == "confirmed"
    # wrong kind for role
    with pytest.raises(VidhError, match="schema validation"):
        agent_ingest.parse_agent_result(
            "sweep",
            _block(
                {
                    "kind": "verifier",
                    "finding_id": "x",
                    "verdict": "denied",
                    "reproduces": False,
                    "notes": "n",
                }
            ),
        )
    # invalid JSON
    with pytest.raises(VidhError, match="not valid JSON"):
        agent_ingest.parse_agent_result("sweep", "```json vidh-result\n{not json}\n```")
    # sweep PASS without candidate_refs rejected at parse time (no mutation possible)
    bad = {"kind": "sweep", "card_outcomes": [{"card": "03-ssrf-egress-redirects", "result": "PASS"}]}
    with pytest.raises(VidhError, match="PASS requires"):
        agent_ingest.parse_agent_result("sweep", _block(bad))
    # verifier confirmed without reproduces=true rejected
    with pytest.raises(VidhError, match="schema validation"):
        agent_ingest.parse_agent_result(
            "poc-verifier",
            _block(
                {
                    "kind": "verifier",
                    "finding_id": "FIND-widget-001",
                    "verdict": "confirmed",
                    "reproduces": False,
                    "notes": "n",
                }
            ),
        )
    # unknown candidate_ref rejected at parse time
    bad2 = dict(SWEEP_RESULT)
    bad2["card_outcomes"] = [{"card": "03-ssrf-egress-redirects", "result": "PASS", "candidate_refs": ["C9"]}]
    with pytest.raises(VidhError, match="unknown candidate_ref"):
        agent_ingest.parse_agent_result("sweep", _block(bad2))


def test_briefs_include_structured_output_contracts(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    intake = config.load_intake(paths)
    plan = workflow.load_plan(paths)
    from vidh import cards as cards_mod

    cards = cards_mod.load_cards(root / "patterns" / "cards")
    kinds = {"sweep": "sweep", "poc-verifier": "verifier", "chain-analyst": "chain", "report-writer": "report"}
    for role, kind in kinds.items():
        text = render_role_brief(role=role, intake=intake, plan=plan, cards=cards, paths=paths)
        assert "## Required output contract (structured result)" in text
        assert "```json vidh-result" in text
        assert f'"kind": "{kind}"' in OUTPUT_CONTRACTS[role][1]
        assert OUTPUT_CONTRACTS[role][0] in text


def test_agent_run_ingests_sweep_result_end_to_end(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    backend = _ScriptedBackend(_block(SWEEP_RESULT))
    run = workflow.run_agent_task(
        root, support.REPO, role="sweep", backend=backend, budget=AgentBudget(max_wall_sec=30), task_ref="sweep-1"
    )
    assert run["status"] == "completed"
    assert "```json vidh-result" in backend.brief  # brief instructed the contract
    assert "Required output contract" in backend.brief

    res = agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])
    assert res["role"] == "sweep"
    assert res["run_id"] == run["run_id"]
    assert res["card_outcomes"] == 3
    assert res["hypotheses_updated"] == 1
    assert res["hypotheses_added"] == 1
    cands = {c["ref"]: c for c in res["candidates"]}
    assert cands["C1"]["id"] == "FIND-widget-001"
    assert cands["C1"]["status"] == "TRIAGED"  # summary provided -> auto-advance
    assert cands["C2"]["id"] == "FIND-widget-002"
    assert cands["C2"]["status"] == "LEAD"  # no summary -> stays LEAD

    doc1 = load_finding(paths.findings_dir / "FIND-widget-001.md")
    assert doc1.meta.status == "TRIAGED"
    assert doc1.meta.cls == "CWE-918 SSRF"
    assert doc1.meta.attacker_gain == "SSRF to internal metadata endpoints"
    assert doc1.meta.component == "src/fetch.py:42"
    doc2 = load_finding(paths.findings_dir / "FIND-widget-002.md")
    assert doc2.meta.status == "LEAD"

    plan = workflow.load_plan(paths)
    by_id = {h.id: h for h in plan.hypotheses}
    assert by_id["H-01"].title == "Updated H-01: SSRF in fetch_url"
    # seeded hypotheses remain; one fresh appended with the next id
    assert "H-02" in by_id
    new_hyp = [h for h in plan.hypotheses if h.title == "Fresh hypothesis about archive extraction"]
    assert len(new_hyp) == 1
    assert new_hyp[0].id.startswith("H-")
    assert new_hyp[0].source == "card-05"

    outcomes = {o.card: o for o in plan.card_outcomes}
    assert outcomes["03-ssrf-egress-redirects"].result == "PASS"
    assert outcomes["03-ssrf-egress-redirects"].candidate_ids == ["FIND-widget-001"]
    assert outcomes["01-authn-session-identity"].result == "SKIP"
    assert outcomes["05-file-path-archive-upload"].result == "FAIL"

    runs = workflow.list_agent_runs_for_target(root, support.REPO)
    assert runs[0]["ingested_at"] is not None
    assert runs[0]["artifact_path"] and runs[0]["brief_path"]
    assert "Sweep done." in (runs[0]["stdout"] or "") or "vidh-result" in (runs[0]["stdout"] or "")
    journal = paths.journal.read_text(encoding="utf-8")
    assert "agent.ingest" in journal

    # double-ingest is refused
    with pytest.raises(VidhError, match="already ingested"):
        agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])


def test_agent_ingest_sweep_prevalidates_before_mutation(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    # unknown card id must fail before any candidate is created
    bad = {
        "kind": "sweep",
        "candidates": SWEEP_RESULT["candidates"],
        "card_outcomes": [{"card": "99-no-such-card", "result": "FAIL"}],
    }
    backend = _ScriptedBackend(_block(bad))
    run = workflow.run_agent_task(root, support.REPO, role="sweep", backend=backend, task_ref="bad-card")
    with pytest.raises(VidhError, match="unknown pattern card"):
        agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])
    assert list(paths.findings_dir.glob("FIND-*.md")) == []
    plan = workflow.load_plan(paths)
    assert all(o.result is None or o.result == "SKIP" for o in plan.card_outcomes)
    # run stays un-ingested so it can never be silently retried as if it worked
    runs = workflow.list_agent_runs_for_target(root, support.REPO)
    assert runs[0]["ingested_at"] is None


def test_ingest_rejects_failed_or_timed_out_runs(tmp_path):
    root = tmp_path / "ws"
    support.start_audit(root)
    backend = _ScriptedBackend(_block(SWEEP_RESULT), exit_code=3)
    run = workflow.run_agent_task(root, support.REPO, role="sweep", backend=backend, task_ref="failed")
    with pytest.raises(VidhError, match="must be completed|only completed"):
        agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])
    with pytest.raises(VidhError, match="not found"):
        agent_ingest.ingest_agent_run(root, support.REPO, 9999)


def _second_finding(root, repo=support.REPO):
    fid = support.new_candidate(
        root, repo, title="Second finding reads metadata credentials via SSRF", summary="Second concrete hypothesis."
    )
    support.verify_simple(root, fid, repo=repo)
    support.record_novelty(root, fid, repo=repo)
    patch_rel = support.stage_patch(root, fid, repo=repo)
    workflow.candidate_gate(
        root,
        repo,
        fid,
        patch=patch_rel,
        regression_result="PoC fails before patch, passes after patch",
        **support.gate_kwargs(),
    )
    return fid


def test_ingest_verifier_verdict_confirmed_and_denied(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    support.verify_simple(root, fid)

    confirmed = _ScriptedBackend(
        _block(
            {
                "kind": "verifier",
                "finding_id": fid,
                "verdict": "confirmed",
                "reproduces": True,
                "control_safe": True,
                "notes": "Re-ran verify run from fresh context; output matches; safe control stayed safe.",
            }
        )
    )
    run = workflow.run_agent_task(
        root, support.REPO, role="poc-verifier", backend=confirmed, finding_id=fid, task_ref="verify-1"
    )
    # finding brief included & quarantined
    assert f'source="finding:{fid}"' in confirmed.brief
    assert "<untrusted_data" in confirmed.brief
    res = agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])
    assert res["verdict"] == "confirmed" and res["reproduces"] is True
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "REPRODUCED"  # ingestion never advances the state machine
    assert "Agent verifier (run-" in doc.meta.verifier_verdict
    assert "confirmed" in doc.meta.verifier_verdict
    assert "control_safe=true" in doc.meta.verifier_verdict
    assert "agent.ingest.verdict" in paths.journal.read_text(encoding="utf-8")

    denied = _ScriptedBackend(
        _block(
            {
                "kind": "verifier",
                "finding_id": fid,
                "verdict": "denied",
                "reproduces": False,
                "control_safe": False,
                "notes": "Could not reproduce on latest tag; control path also diverged.",
            }
        )
    )
    run2 = workflow.run_agent_task(
        root, support.REPO, role="poc-verifier", backend=denied, finding_id=fid, task_ref="verify-2"
    )
    res2 = agent_ingest.ingest_agent_run(root, support.REPO, run2["run_id"])
    assert res2["verdict"] == "denied"
    doc2 = load_finding(paths.findings_dir / f"{fid}.md")
    assert "denied" in doc2.meta.verifier_verdict
    assert "reproduces=false" in doc2.meta.verifier_verdict


def test_ingest_verifier_rejects_terminal_candidate(tmp_path):
    root = tmp_path / "ws"
    fid, paths = support.make_finding(root)
    backend = _ScriptedBackend(
        _block({"kind": "verifier", "finding_id": fid, "verdict": "confirmed", "reproduces": True, "notes": "ok"})
    )
    run = workflow.run_agent_task(root, support.REPO, role="poc-verifier", backend=backend, task_ref="verify-terminal")
    with pytest.raises(GateError, match="terminal candidate"):
        agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])


def test_ingest_chain_and_report_results(tmp_path):
    root = tmp_path / "ws"
    fid1, paths = support.make_finding(root)
    fid2 = _second_finding(root)
    chain_backend = _ScriptedBackend(
        _block(
            {
                "kind": "chain",
                "chains": [
                    {
                        "finding_ids": [fid1, fid2],
                        "link_evidences": ["response body from finding 1 feeds the credential read in finding 2"],
                        "end_state_impact": "SSRF -> metadata credential read (end-state scored)",
                        "combined_cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
                    }
                ],
                "notes": "verified locally",
            }
        )
    )
    run = workflow.run_agent_task(root, support.REPO, role="chain-analyst", backend=chain_backend, task_ref="chain-1")
    res = agent_ingest.ingest_agent_run(root, support.REPO, run["run_id"])
    assert res["chains"] == [1]
    for fid in (fid1, fid2):
        doc = load_finding(paths.findings_dir / f"{fid}.md")
        assert "chain-1" in doc.get_section("Attack chain")

    # chain with unverified/empty evidence rejected at parse time
    bad_chain = _ScriptedBackend(
        _block(
            {
                "kind": "chain",
                "chains": [{"finding_ids": [fid1, fid2], "link_evidences": ["N/A"], "end_state_impact": "impact"}],
            }
        )
    )
    bad_run = workflow.run_agent_task(root, support.REPO, role="chain-analyst", backend=bad_chain, task_ref="chain-bad")
    with pytest.raises(VidhError, match="schema validation"):
        agent_ingest.ingest_agent_run(root, support.REPO, bad_run["run_id"])

    report_backend = _ScriptedBackend(_block({"kind": "report", "finding_ids": [fid1], "notes": "reviewed"}))
    run2 = workflow.run_agent_task(
        root, support.REPO, role="report-writer", backend=report_backend, task_ref="report-1"
    )
    res2 = agent_ingest.ingest_agent_run(root, support.REPO, run2["run_id"])
    assert len(res2["reports"]) == 1 and res2["reports"][0].endswith("REPORT.md")
    assert (paths.report_dir / fid1 / "REPORT.md").exists()

    # report ingestion on a non-FINDING candidate fails before generating anything
    lead = support.new_candidate(root, title="Lead only", triaged=False)
    bad_report = _ScriptedBackend(_block({"kind": "report", "finding_ids": [lead], "notes": "x"}))
    run3 = workflow.run_agent_task(root, support.REPO, role="report-writer", backend=bad_report, task_ref="report-bad")
    with pytest.raises(GateError, match="FINDING candidates only"):
        agent_ingest.ingest_agent_run(root, support.REPO, run3["run_id"])
    assert not (paths.report_dir / lead / "REPORT.md").exists()


def test_cli_agent_run_ingest_and_ingest_command(tmp_path):
    root = tmp_path / "ws"
    assert runner.invoke(app, ["--workspace", str(root), "init"]).exit_code == 0
    support.add_target(root)
    assert (
        runner.invoke(
            app, ["--workspace", str(root), "audit", "start", support.REPO, "--offline", "--surface", "web_sessions"]
        ).exit_code
        == 0
    )

    stub = tmp_path / "sweep_stub.py"
    stub.write_text(
        "import json, sys\n"
        f"result = {SWEEP_RESULT!r}\n"
        "digest = sys.stdin.read()\n"
        "print('brief_has_contract', 'Required output contract' in digest)\n"
        "print('```json vidh-result')\n"
        "print(json.dumps(result))\n"
        "print('```')\n",
        encoding="utf-8",
    )
    r = runner.invoke(
        app,
        [
            "--workspace",
            str(root),
            "agent",
            "run",
            support.REPO,
            "--role",
            "sweep",
            "--backend-cmd",
            f"{sys.executable} {stub}",
            "--task-ref",
            "cli-sweep",
            "--timeout",
            "30",
            "--ingest",
        ],
    )
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["status"] == "completed"
    assert out["ingest"]["candidates"][0]["id"] == "FIND-widget-001"
    assert "brief_has_contract True" in out["stdout"]

    # second ingest via explicit command must refuse (already ingested)
    r2 = runner.invoke(app, ["--workspace", str(root), "agent", "ingest", support.REPO, f"run-{out['run_id']}"])
    assert r2.exit_code == 1
    assert "already ingested" in r2.output

    # agent runs text output shows ingestion state and run paths recorded
    r3 = runner.invoke(app, ["--workspace", str(root), "agent", "runs", support.REPO])
    assert r3.exit_code == 0
    assert "ingested=yes" in r3.output

    r4 = runner.invoke(app, ["--workspace", str(root), "agent", "ingest", support.REPO, "not-a-run"])
    assert r4.exit_code == 1


def test_ledger_migration_adds_new_agent_run_columns(tmp_path):
    import sqlite3

    db = tmp_path / "old.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE agent_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT, role TEXT, task_ref TEXT, "
            "status TEXT, started_at TEXT, finished_at TEXT, exit_code INTEGER, detail TEXT)"
        )
        conn.execute(
            "CREATE TABLE findings (id TEXT PRIMARY KEY, repo TEXT, audit_id INTEGER, status TEXT, class TEXT, "
            "component TEXT, confidence TEXT, cvss TEXT, file_path TEXT, created_at TEXT, updated_at TEXT)"
        )
        conn.commit()
    init_db(db)
    with sqlite3.connect(db) as conn:
        agent_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_runs)").fetchall()}
        finding_cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
    assert {"brief_path", "artifact_path", "stdout", "ingested_at"} <= agent_cols
    assert {"advisory_url", "external_state"} <= finding_cols
    # migration is idempotent
    init_db(db)


def test_ingest_result_file_raw_json_and_fenced_block(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    result = dict(SWEEP_RESULT)
    raw = tmp_path / "result.json"
    raw.write_text(json.dumps(result), encoding="utf-8")
    res = agent_ingest.ingest_result_file(root, support.REPO, "sweep", raw)
    assert res["role"] == "sweep"
    assert res["source"] == str(raw)
    assert [c["id"] for c in res["candidates"]] == ["FIND-widget-001", "FIND-widget-002"]
    doc = load_finding(paths.findings_dir / "FIND-widget-001.md")
    assert doc.meta.status == "TRIAGED"

    # fenced block works too
    fenced = tmp_path / "result.md"
    fenced.write_text(
        _block(
            {**result, "candidates": [], "card_outcomes": [], "hypotheses": [{"title": "another", "source": "card-01"}]}
        ),
        encoding="utf-8",
    )
    res2 = agent_ingest.ingest_result_file(root, support.REPO, "sweep", fenced)
    assert res2["hypotheses_added"] == 1


def test_cli_agent_ingest_manual_file(tmp_path):
    root = tmp_path / "ws"
    assert runner.invoke(app, ["--workspace", str(root), "init"]).exit_code == 0
    support.add_target(root)
    r = runner.invoke(
        app, ["--workspace", str(root), "audit", "start", support.REPO, "--offline", "--surface", "web_sessions"]
    )
    assert r.exit_code == 0
    f = tmp_path / "sweep.json"
    f.write_text(json.dumps(SWEEP_RESULT), encoding="utf-8")
    r = runner.invoke(
        app, ["--workspace", str(root), "agent", "ingest", support.REPO, "--role", "sweep", "--file", str(f)]
    )
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["role"] == "sweep"
    assert out["candidates"][0]["status"] == "TRIAGED"
    # wrong combo rejected
    r2 = runner.invoke(
        app, ["--workspace", str(root), "agent", "ingest", support.REPO, "run-1", "--file", str(f), "--role", "sweep"]
    )
    assert r2.exit_code == 1
    assert "not both" in r2.output


def test_check_result_file_does_not_mutate(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    raw = tmp_path / "sweep.json"
    raw.write_text(json.dumps(SWEEP_RESULT), encoding="utf-8")
    res = agent_ingest.check_result_file("sweep", raw)
    assert res["ok"] is True
    assert res["role"] == "sweep"
    assert len(res["candidates"]) == 2
    # no files created
    assert list(paths.findings_dir.glob("FIND-*.md")) == []

    r = runner.invoke(app, ["agent", "check-result", "--role", "sweep", "--file", str(raw)])
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["ok"] is True
