import sqlite3

import pytest
import support

from vidh import config, report, workflow
from vidh.errors import GateError, SchemaError, StateTransitionError, VidhError
from vidh.findings import (
    COUNTEREVIDENCE,
    ROOT_CAUSE,
    SECTION_ORDER,
    get_observed,
    load_finding,
    parse_finding_text,
    save_finding,
    set_reproduction,
)
from vidh.gates import impact_filter_errors


def reproduced_candidate(tmp_path, *, bypass=False, novelty=True, repo=support.REPO):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root, repo)
    fid = support.new_candidate(root, repo, bypass=bypass)
    support.verify_simple(root, fid, repo=repo)
    if novelty:
        support.record_novelty(root, fid, repo=repo)
    patch_rel = support.stage_patch(root, fid, repo=repo)
    return root, fid, patch_rel, config.resolve_target(root, repo)


def gate_call(root, fid, patch_rel, overrides=None, repo=support.REPO):
    kw = support.gate_kwargs(overrides)
    kw.setdefault("patch", patch_rel)
    kw.setdefault("regression_result", "PoC fails before patch, passes after patch")
    return workflow.candidate_gate(root, repo, fid, **kw)


# --------------------------------------------------------------------------- findings file


def test_candidate_new_parses_and_has_all_sections(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    doc = workflow.candidate_new(
        root,
        support.REPO,
        title="Sibling URL fetch skips the SSRF guard",
        cls="CWE-918 SSRF",
        component="src/fetch.py:42",
        source="card-03",
        summary="A concrete hypothesis about fetch_url.",
        root_cause="The guard is missing on the sibling path.",
    )
    assert doc.meta.id == "FIND-widget-001"
    paths = config.resolve_target(root, support.REPO)
    raw = (paths.findings_dir / "FIND-widget-001.md").read_text(encoding="utf-8")
    parsed = parse_finding_text(raw)
    assert parsed.meta.id == "FIND-widget-001"
    assert parsed.title == "Sibling URL fetch skips the SSRF guard"
    for heading in SECTION_ORDER:
        assert heading in parsed.sections, heading
    assert parsed.meta.status == "LEAD"
    # Failed parse for missing frontmatter
    with pytest.raises(SchemaError):
        parse_finding_text("# no frontmatter\n")


def test_candidate_new_requires_title_class_component(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    with pytest.raises(VidhError, match="title"):
        workflow.candidate_new(root, support.REPO, title="<short title>", cls="CWE-1", component="a:1")
    with pytest.raises(VidhError, match="class"):
        workflow.candidate_new(root, support.REPO, title="T", cls="", component="a:1")
    with pytest.raises(VidhError, match="component"):
        workflow.candidate_new(root, support.REPO, title="T", cls="CWE-1", component="TBD")


def test_advance_prerequisites_and_illegal_transitions(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root, triaged=False, summary="")

    with pytest.raises(StateTransitionError, match="illegal state transition"):
        workflow.candidate_advance(root, support.REPO, fid, "FINDING")
    with pytest.raises(StateTransitionError, match="illegal state transition"):
        workflow.candidate_advance(root, support.REPO, fid, "REPRODUCED")
    with pytest.raises(GateError, match="hypothesis"):
        workflow.candidate_advance(root, support.REPO, fid, "TRIAGED")
    workflow.candidate_advance(
        root, support.REPO, fid, "TRIAGED", hypothesis="Concrete hypothesis", sink="src/fetch.py:42"
    )
    paths = config.resolve_target(root, support.REPO)
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "TRIAGED"
    # REPRODUCED requires captured observed output
    with pytest.raises(GateError, match="observed|PoC"):
        workflow.candidate_advance(root, support.REPO, fid, "REPRODUCED")
    # Terminal-ish dispositions require reason
    with pytest.raises(GateError, match="reason"):
        workflow.candidate_advance(root, support.REPO, fid, "NEAR-MISS")
    doc2 = workflow.candidate_advance(
        root, support.REPO, fid, "NEAR-MISS", reason="lab cannot be built deterministically"
    )
    assert doc2.meta.status == "NEAR-MISS"
    with pytest.raises(StateTransitionError):
        workflow.candidate_advance(root, support.REPO, fid, "TRIAGED")


def test_observed_extraction_handles_backticks_in_output(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    paths = config.resolve_target(root, support.REPO)
    p = paths.findings_dir / f"{fid}.md"
    doc = load_finding(p)
    observed = "AssertionError: ```weird``` output\nline2"
    set_reproduction(doc, observed=observed, command="python poc.py", exit_code=1, cwd="labs/x")
    save_finding(p, doc)
    again = load_finding(p)
    assert get_observed(again) == observed
    assert again.title == doc.title  # title is not duplicated after save/load roundtrips


# --------------------------------------------------------------------------- impact filter


@pytest.mark.parametrize(
    "gain,ok",
    [
        ("", False),
        ("<concrete gain>", False),
        ("best practice improvement", False),
        ("quadratic CPU slowdown benchmark regression", False),
        ("slow path performance regression in parser", False),
        ("unbounded allocation / OOM memory exhaustion denial of service from a tiny input", True),
        ("auth bypass lets a low-priv user read another tenant's data (cross-tenant read)", True),
        ("SSRF to cloud metadata endpoint leaks credentials", True),
    ],
)
def test_impact_only_filter(gain, ok):
    errors = impact_filter_errors(gain)
    assert (errors == []) is ok


# --------------------------------------------------------------------------- gate validation


def test_gate_requires_reproduced_or_fix_tested_state(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    with pytest.raises(GateError, match="REPRODUCED or FIX-TESTED"):
        workflow.candidate_gate(root, support.REPO, fid, **support.gate_kwargs())


def test_gate_blocks_missing_counterevidence(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path)
    kw = support.gate_kwargs()
    kw.pop("counterevidence")
    kw["patch"] = patch_rel
    kw["regression_result"] = "fails unpatched / passes patched"
    with pytest.raises(GateError, match="Strongest case against"):
        workflow.candidate_gate(root, support.REPO, fid, **kw)
    assert load_finding(paths.findings_dir / f"{fid}.md").meta.status == "REPRODUCED"


def test_gate_blocks_low_confidence_finding_but_allows_queue(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path)
    with pytest.raises(GateError, match="confidence High or Medium"):
        gate_call(root, fid, patch_rel, {"confidence": "Low"})
    assert load_finding(paths.findings_dir / f"{fid}.md").meta.status == "REPRODUCED"
    # Low confidence + failed gate resolved as QUEUE is allowed
    doc = gate_call(
        root,
        fid,
        patch_rel,
        {
            "confidence": "Low",
            "quality": "fail",
            "disposition": "queue",
            "reason": "low confidence pending more evidence",
        },
    )
    assert doc.meta.status == "QUEUE"


def test_gate_blocks_missing_novelty(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path, novelty=False)
    with pytest.raises(GateError, match="Novelty|Queries run"):
        gate_call(root, fid, patch_rel)
    assert load_finding(paths.findings_dir / f"{fid}.md").meta.status == "REPRODUCED"


def test_gate_blocks_perf_only_attacker_gain(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path)
    with pytest.raises(GateError, match="performance-only"):
        gate_call(
            root, fid, patch_rel, {"attacker_gain": "quadratic CPU slowdown in benchmark, performance regression"}
        )
    assert load_finding(paths.findings_dir / f"{fid}.md").meta.status == "REPRODUCED"


def test_gate_accepts_amplified_dos_gain(tmp_path):
    root, fid, patch_rel, _ = reproduced_candidate(tmp_path)
    doc = gate_call(
        root,
        fid,
        patch_rel,
        {
            "attacker_gain": "Unbounded allocation causes OOM memory exhaustion denial of service of a worker "
            "from a tiny input (memory exhaustion amplification).",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        },
    )
    assert doc.meta.status == "FINDING"


def test_failed_gate_requires_disposition_and_reason(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path)
    with pytest.raises(GateError, match="disposition"):
        gate_call(root, fid, patch_rel, {"quality": "fail"})
    with pytest.raises(GateError, match="reason"):
        gate_call(root, fid, patch_rel, {"quality": "fail", "disposition": "queue"})
    doc = gate_call(
        root,
        fid,
        patch_rel,
        {"quality": "fail", "disposition": "drop", "reason": "hardening gap with no attacker-controlled trigger"},
    )
    assert doc.meta.status == "DROP"
    p = paths.findings_dir / f"{fid}.md"
    saved = load_finding(p)
    assert "Verdict: DROP" in saved.get_section("four gates")
    with sqlite3.connect(root / "ledger.sqlite") as conn:
        rows = dict(conn.execute("SELECT gate, verdict FROM gate_verdicts WHERE finding_id=?", (fid,)).fetchall())
    assert rows == {"real": "pass", "novel": "pass", "impact": "pass", "quality": "fail"}


def test_bypass_requires_fix_verification(tmp_path):
    root, fid, patch_rel, _ = reproduced_candidate(tmp_path, bypass=True)
    kw = support.gate_kwargs()
    kw["patch"] = patch_rel
    kw["regression_result"] = "fails unpatched / passes patched"
    with pytest.raises(GateError, match="Fix verification"):
        workflow.candidate_gate(root, support.REPO, fid, **kw)
    # With all fix-verification fields recorded it passes
    kw.update(
        {
            "fix_original": "CVE-2026-0001 fix: invariant X must hold on all sibling routes",
            "fix_retest": "PoC re-run on fixed code still reproduces",
            "fix_adjacent": "encoding/case/alt-entry variants tried and recorded",
            "fix_depth": "root-cause",
            "fix_verdict": "incomplete-fix confirmed",
        }
    )
    doc = workflow.candidate_gate(root, support.REPO, fid, **kw)
    assert doc.meta.status == "FINDING"
    assert "incomplete-fix confirmed" in doc.get_section("fix verification")


def test_full_gate_produces_finding_and_records_ledger(tmp_path):
    fid, paths = support.make_finding(tmp_path / "ws")
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "FINDING"
    assert doc.meta.gates.all_pass()
    assert doc.meta.confidence == "High"
    assert doc.meta.novelty_checked_at
    assert "Verdict: FINDING" in doc.get_section("four gates")
    assert get_observed(doc)
    with sqlite3.connect(paths.root / "ledger.sqlite") as conn:
        status = conn.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0]
        gates = dict(conn.execute("SELECT gate, verdict FROM gate_verdicts WHERE finding_id=?", (fid,)).fetchall())
    assert status == "FINDING"
    assert gates == {"real": "pass", "novel": "pass", "impact": "pass", "quality": "pass"}
    journal = paths.journal.read_text(encoding="utf-8")
    assert "candidate.gate" in journal
    assert "RESEARCH" not in journal


def test_counterevidence_section_persisted(tmp_path):
    root, fid, patch_rel, paths = reproduced_candidate(tmp_path)
    gate_call(root, fid, patch_rel)
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    section = doc.get_section(COUNTEREVIDENCE)
    assert "Strongest case against:" in section
    assert "Confidence: High" in section
    assert "Severity-change conditions:" in section


def test_root_cause_placeholder_blocks_gate(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root, root_cause="")
    support.verify_simple(root, fid)
    support.record_novelty(root, fid)
    patch_rel = support.stage_patch(root, fid)
    with pytest.raises(GateError, match="Why the control fails"):
        gate_call(root, fid, patch_rel)


# --------------------------------------------------------------------------- one-root-cause guard


def test_report_refuses_bundled_root_causes_without_human_override(tmp_path):
    fid, paths = support.make_finding(tmp_path / "ws")
    p = paths.findings_dir / f"{fid}.md"
    doc = load_finding(p)
    section = doc.get_section(ROOT_CAUSE)
    doc.set_section(ROOT_CAUSE, section + "\n- Code path: src/second.py:99")
    save_finding(p, doc)
    with pytest.raises(GateError, match="one-root-cause"):
        report.generate_report(paths.root, support.REPO, fid)
    out = report.generate_report(paths.root, support.REPO, fid, human_override="Kshitij Nigam: split review approved")
    assert out.exists()
    saved = load_finding(p)
    assert saved.meta.human_override == "Kshitij Nigam: split review approved"
