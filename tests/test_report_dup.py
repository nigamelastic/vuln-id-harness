import json

import pytest
import support

from vidh import dupcheck, report, workflow
from vidh.errors import GateError, NotFoundError, VidhError
from vidh.findings import load_finding


def test_dupcheck_offline_requires_results_file(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    with pytest.raises(VidhError, match="results-file"):
        dupcheck.run_dup_check(root, support.REPO, fid, offline=True)
    _ = paths


def test_dupcheck_allows_none_matches_string(tmp_path):
    from vidh import config
    from vidh.findings import load_finding
    from vidh.gates import check_novelty

    root = tmp_path / "ws"
    config.init_workspace(root)
    support.start_audit(root)
    fid = support.new_candidate(root)
    path = root / "workspaces" / "widget" / "findings" / f"{fid}.md"
    doc = load_finding(path)
    doc.set_section(
        "Novelty / duplicate check — METHODOLOGY § gate",
        "- Queries run: repo:acme/widget foo\n"
        "- Matches found: none\n"
        "- Why not a duplicate / or why it is a bypass: no match\n"
        "- Checked at: 2027-01-01",
    )
    doc.meta.novelty_checked_at = "2027-01-01"
    assert check_novelty(doc) == []


def test_dupcheck_records_section_and_timestamp(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    res = support.record_novelty(root, fid)
    assert res is None
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.novelty_checked_at == "2026-12-28"
    section = doc.get_section("novelty")
    assert "Queries run:" in section
    assert "Matches found: none" in section
    assert "Checked at: 2026-12-28" in section


def test_dupcheck_duplicate_of_transitions_candidate(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root, triaged=False)
    nfile = paths.research_dir / "dup.json"
    nfile.write_text(
        json.dumps(
            {
                "queries": ["repo:acme/widget SSRF"],
                "matches": ["GHSA-xxxx-yyyy-zzzz: identical SSRF in fetch_url"],
                "assessment": "Exact duplicate of published advisory GHSA-xxxx-yyyy-zzzz",
                "checked_at": "2026-12-28",
            }
        ),
        encoding="utf-8",
    )
    res = dupcheck.run_dup_check(root, support.REPO, fid, results_file=nfile, duplicate_of="GHSA-xxxx-yyyy-zzzz")
    assert res["status"] == "DUPLICATE"
    doc = load_finding(paths.findings_dir / f"{fid}.md")
    assert doc.meta.status == "DUPLICATE"
    assert "Verdict: DUPLICATE" in doc.get_section("four gates")
    assert "GHSA-xxxx-yyyy-zzzz" in doc.get_section("novelty")


def test_dupcheck_rejects_incomplete_results_record(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    nfile = paths.research_dir / "bad.json"
    nfile.write_text(json.dumps({"queries": [], "matches": "", "assessment": ""}), encoding="utf-8")
    with pytest.raises(VidhError, match="invalid dup-check record"):
        dupcheck.run_dup_check(root, support.REPO, fid, results_file=nfile)


def test_report_and_handoff_for_finding(tmp_path):
    root = tmp_path / "ws"
    fid, paths = support.make_finding(root)
    report_path = report.generate_report(root, support.REPO, fid)
    text = report_path.read_text(encoding="utf-8")
    for heading in report.REPORT_HEADINGS:
        assert heading in text
    assert "HUMAN REVIEWS AND SUBMITS" in text
    assert "acme/widget" in text
    assert "nigamelastic" in text
    assert "github-pvr" in text
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" in text
    assert report_path.parent.name == fid
    assert (report_path.parent / "metadata.json").exists()

    handoffs = report.make_handoff(root, support.REPO)
    assert len(handoffs) == 1
    h = handoffs[0]
    hdir = paths.handoff_dir / fid
    assert h["handoff_dir"] == str(hdir)
    assert h["signed_off"] is False
    for name in ("REPORT.md", "PATCH.diff", "CHECKLIST.md", "SUBMISSION-STEPS.md", "metadata.json"):
        assert (hdir / name).is_file(), name
    assert not (hdir / "SIGNED-OFF").exists()
    assert list((hdir / "POC").glob("*.py"))
    checklist = (hdir / "CHECKLIST.md").read_text(encoding="utf-8")
    assert "github-pvr" in checklist
    assert "- [ ]" in checklist
    steps = (hdir / "SUBMISSION-STEPS.md").read_text(encoding="utf-8")
    assert "SIGNED-OFF" in steps
    assert "never submits" in steps.lower() or "never" in steps

    # A human creates SIGNED-OFF; harness only reports it, never creates it.
    (hdir / "SIGNED-OFF").write_text("Approved by human reviewer, 2026-12-28\n", encoding="utf-8")
    again = report.make_handoff(root, support.REPO, fid)
    assert again[0]["signed_off"] is True
    assert json.loads((hdir / "metadata.json").read_text(encoding="utf-8"))["human_signoff_required"].endswith(
        "SIGNED-OFF"
    )


def test_report_gen_requires_finding(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    fid = support.new_candidate(root)
    with pytest.raises(GateError, match="status FINDING"):
        report.generate_report(root, support.REPO, fid)
    with pytest.raises(NotFoundError, match="no FINDING"):
        report.make_handoff(root, support.REPO)
    _ = paths


def test_handoff_rejects_non_finding_id(tmp_path):
    root = tmp_path / "ws"
    support.start_audit(root)
    fid = support.new_candidate(root)
    with pytest.raises(GateError, match="FINDING"):
        report.make_handoff(root, support.REPO, fid)


def test_export_findings_markdown(tmp_path):
    root = tmp_path / "ws"
    fid, paths = support.make_finding(root)
    md = report.export_findings_markdown(root, include_learnings=False)
    assert "| ID | Target | Finding | Class | CVSS | Status |" in md
    assert fid in md
    assert "acme/widget" in md
    assert "FINDING" in md
    single = report.export_findings_markdown(root, support.REPO, include_learnings=False)
    assert single == md
    with_learnings = report.export_findings_markdown(root, include_learnings=True)
    assert "## Learnings" in with_learnings


def test_audit_status_reflects_finding(tmp_path):
    root = tmp_path / "ws"
    fid, paths = support.make_finding(root)
    st = workflow.audit_status(root, support.REPO)
    assert st["findings_count"] == 1
    assert st["findings_by_status"] == {"FINDING": 1}
    assert st["findings"][0]["gates"] == {
        "real": "pass",
        "novel": "pass",
        "impact": "pass",
        "quality": "pass",
    }
    assert st["cards_pending"]
    # status still shows card coverage
    assert st["cards_resolved"] + len(st["cards_pending"]) == st["cards_total"]


def test_reports_do_not_have_absolute_handoff_submit_commands():
    src = report.__file__
    text = open(src, encoding="utf-8").read()
    for forbidden in ("-X POST", "--method POST", "smtplib", "requests.post", "httpx.post"):
        assert forbidden not in text
