import sqlite3
from pathlib import Path

import pytest
import support

from vidh import cards as cards_mod
from vidh import config, workflow
from vidh.errors import CardValidationError, VidhError

SEED_CARDS_DIR = config.SEED_DIR / "patterns" / "cards"


def card_text(
    cid: str = "99-demo-card",
    *,
    impact_gate: list[str] | None = None,
    skip_section: str | None = None,
    body_extra: str = "",
    surface_tags: list[str] | None = None,
    cwes: list[str] | None = None,
) -> str:
    gate = (
        impact_gate
        if impact_gate is not None
        else [
            "counts only with real impact",
            "NOT: performance-only or below-the-bar issues",
        ]
    )
    cwe_list = cwes if cwes is not None else ["CWE-918"]
    fm = "\n".join(
        [
            "---",
            f"id: {cid}",
            f"title: Demo card {cid}",
            "cwes:",
            *[f"  - {c}" for c in cwe_list],
            "applies_to:",
            "  - any target with URL-taking features",
            "attack_surfaces:",
            "  - HTTP client calls",
            "impact_gate:",
            *[f"  - {g!r}" for g in gate],
            "surface_tags:",
            *[f"  - {t}" for t in (surface_tags or ["always"])],
            "---",
            "",
            f"# {cid}",
            "",
        ]
    )
    sections = [
        "What to look for",
        "Attack variants to try",
        "Local verification",
        "Evidence to capture",
        "Drop / false-positive conditions",
        "Worked examples",
        "Common false positives",
        "Discipline hooks",
        "References",
    ]
    body = []
    for s in sections:
        if s == skip_section:
            continue
        body += [f"## {s}", "", f"Concrete content for {s.lower()} with enough detail.", ""]
    return fm + "\n".join(body) + body_extra


def test_seed_library_loads_and_validates():
    cards = cards_mod.load_cards(SEED_CARDS_DIR)
    assert len(cards) == 13
    ids = [c.id for c in cards]
    assert ids[0] == "01-authn-session-identity"
    assert "13-recent-fix-bypass-mining" in ids
    for c in cards:
        assert cards_mod.validate_card(c) == []
        for required in cards_mod.REQUIRED_SECTIONS:
            assert required in c.sections, (c.id, required)
        assert any("NOT" in g or "drop" in g.lower() or "below the bar" in g.lower() for g in c.impact_gate), c.id
    stats = cards_mod.validate_library(SEED_CARDS_DIR)
    assert stats == {"cards": 13}


def test_parse_card_accepts_valid_and_rejects_violations(tmp_path):
    valid = cards_mod.parse_card(card_text(), path=Path("99-demo-card.md"))
    assert valid.id == "99-demo-card"
    assert valid.cwes == ["CWE-918"]
    assert valid.surface_tags == ["always"]

    cases = [
        (card_text(skip_section="Evidence to capture"), "missing required section"),
        (card_text(cid="99-demo-card", body_extra="\nTODO: fill later\n"), "TODO"),
        (card_text(cid="99-demo-card", impact_gate=["counts only with real impact"]), "NOT/drop"),
        (card_text(cid="99-demo-card", cwes=["not-a-cwe"]), "CWE"),
        ("# no frontmatter\n\n## What to look for\n", "no YAML frontmatter"),
        (card_text(cid="98-other-id"), "filename stem"),
    ]
    for text, match in cases:
        with pytest.raises(CardValidationError, match=match):
            cards_mod.parse_card(text, path=Path("99-demo-card.md"))


def test_select_applicable_cards_by_surface():
    cards = cards_mod.load_cards(SEED_CARDS_DIR)
    app, skipped = cards_mod.select_applicable_cards(cards, ["url_fetch"])
    assert set(app) == {
        "03-ssrf-egress-redirects",
        "04-parser-canonicalization",
        "05-file-path-archive-upload",
        "11-dos-amplification-limits",
        "13-recent-fix-bypass-mining",
    }
    assert len(app) + len(skipped) == 13
    assert all(reason.startswith("not applicable:") for _, reason in skipped)

    app_oauth, _ = cards_mod.select_applicable_cards(cards, ["oauth"])
    assert set(app_oauth) == {
        "01-authn-session-identity",
        "07-oauth-oidc-jwt-sso",
        "08-mcp-agent-tool-boundaries",
        "13-recent-fix-bypass-mining",
    }

    app_none, skipped_none = cards_mod.select_applicable_cards(cards, [])
    assert app_none == ["13-recent-fix-bypass-mining"]
    assert len(skipped_none) == 12


def test_audit_start_plan_card_outcomes_and_hypotheses(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root, surfaces=("web_sessions",))
    plan = workflow.load_plan(paths)
    assert plan.status == "running"
    assert len(plan.card_outcomes) == 13
    pending = [o for o in plan.card_outcomes if o.result is None]
    skipped = [o for o in plan.card_outcomes if o.result == "SKIP"]
    assert len(pending) == len(plan.applicable_cards)
    assert len(pending) + len(skipped) == 13
    assert all(o.reason and "not applicable" in o.reason for o in skipped)
    assert {o.card for o in pending} == set(plan.applicable_cards)
    assert "13-recent-fix-bypass-mining" in plan.applicable_cards
    assert len(plan.hypotheses) == len(plan.applicable_cards)
    assert all(h.source.startswith("card-") for h in plan.hypotheses)
    assert paths.sweep_brief.exists()
    assert (
        "Sweep brief" in paths.sweep_brief.read_text(encoding="utf-8")
        or "sweep brief" in paths.sweep_brief.read_text(encoding="utf-8").lower()
    )
    # ledger card_outcomes synced
    with sqlite3.connect(root / "ledger.sqlite") as conn:
        rows = conn.execute("SELECT card_id, result, reason FROM card_outcomes").fetchall()
    assert len(rows) == 13


def test_audit_start_rejects_unknown_surface(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.add_target(root)
    with pytest.raises(VidhError, match="unknown surface"):
        workflow.audit_start(root, support.REPO, offline=True, surfaces=["not-a-surface"])


def test_audit_card_rules_and_audit_report(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    plan = workflow.load_plan(paths)
    pending_ids = [o.card for o in plan.card_outcomes if o.result is None]

    with pytest.raises(VidhError, match="unknown pattern card"):
        workflow.audit_card(root, support.REPO, "99-nope", result="FAIL")
    with pytest.raises(VidhError, match="SKIP requires a reason"):
        workflow.audit_card(root, support.REPO, pending_ids[0], result="SKIP")
    with pytest.raises(VidhError, match="PASS means a candidate"):
        workflow.audit_card(root, support.REPO, pending_ids[0], result="PASS")
    with pytest.raises(VidhError, match="does not exist"):
        workflow.audit_card(root, support.REPO, pending_ids[0], result="PASS", candidate_ids=["FIND-widget-999"])

    fid = support.new_candidate(root)
    first = workflow.audit_card(
        root,
        support.REPO,
        pending_ids[0],
        result="PASS",
        surfaces=["handlers/base.py"],
        variants=["backslash", "htab"],
        candidate_ids=[fid],
    )
    assert first.result == "PASS" and first.candidate_ids == [fid]
    for cid in pending_ids[1:]:
        workflow.audit_card(root, support.REPO, cid, result="FAIL", surfaces=["scanned routes"])

    # Pending resolution: report reflects completion and no silent skips
    report_path = workflow.audit_report(root, support.REPO)
    text = report_path.read_text(encoding="utf-8")
    assert "13 total, 13 resolved, 0 pending" in text
    assert "PENDING" not in text
    assert "| 13-recent-fix-bypass-mining |" in text
    plan2 = workflow.load_plan(paths)
    assert plan2.status == "complete"
    with sqlite3.connect(root / "ledger.sqlite") as conn:
        status = conn.execute("SELECT status FROM audits ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert status == "complete"

    st = workflow.audit_status(root, support.REPO)
    assert st["cards_resolved"] == 13 and st["cards_pending"] == []
    assert st["findings_count"] == 1
    assert "TRIAGED" in st["findings_by_status"]


def test_audit_report_lists_pending_cards(tmp_path):
    root = tmp_path / "ws"
    paths = support.start_audit(root)
    report_path = workflow.audit_report(root, support.REPO)
    text = report_path.read_text(encoding="utf-8")
    assert "PENDING" in text
    assert "Pending work" in text
    assert workflow.load_plan(paths).status == "running"


def test_new_pattern_card_is_picked_up_automatically(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    seed = (SEED_CARDS_DIR / "02-authz-tenant-isolation.md").read_text(encoding="utf-8")
    custom = seed.replace("id: 02-authz-tenant-isolation", "id: 14-custom-web-check", 1)
    (root / "patterns" / "cards" / "14-custom-web-check.md").write_text(custom, encoding="utf-8")
    paths = support.start_audit(root, repo="acme/other", surfaces=("web_sessions",))
    plan = workflow.load_plan(paths)
    assert "14-custom-web-check" in plan.applicable_cards
    assert len(plan.card_outcomes) == 14
