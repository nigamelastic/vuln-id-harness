import sqlite3

import pytest
import support

from vidh import config, workflow
from vidh.errors import VidhError
from vidh.journal import append_journal, read_journal
from vidh.ledger import add_event, connect, init_db, list_events, record_audit_event


def test_ledger_events_and_journal(tmp_path):
    db = tmp_path / "ledger.sqlite"
    init_db(db)
    conn = connect(db)
    add_event(conn, actor="cli", action="test.action", repo="acme/widget", ref="x", detail={"k": 1})
    events = list_events(conn, "acme/widget")
    assert len(events) == 1
    assert events[0]["action"] == "test.action"
    conn.close()

    journal = tmp_path / "journal.md"
    record_audit_event(
        tmp_path,
        connect(db),
        actor="cli",
        action="x.y",
        repo="acme/widget",
        ref="r1",
        detail="hello",
        journal_path=journal,
    )
    content = journal.read_text(encoding="utf-8")
    assert "| x.y | acme/widget | r1 | hello" in content
    assert content.startswith("# Audit journal (append-only)")
    append_journal(journal, actor="cli", action="second", target="t", ref="r2", detail="more")
    lines = read_journal(journal)
    assert len(lines) == 2
    assert journal.read_text(encoding="utf-8").startswith(content)


def test_intake_add_is_idempotent_and_updates_target(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    support.add_target(root)
    support.add_target(root, channel="email", contact="security@acme.example")
    with sqlite3.connect(root / "ledger.sqlite") as conn:
        rows = conn.execute("SELECT repo, disclosure_channel, contact FROM targets").fetchall()
    assert rows == [("acme/widget", "email", "security@acme.example")]
    # journal is append-only: both intake.add events retained
    lines = read_journal(config.resolve_target(root, support.REPO).journal)
    assert sum(1 for line in lines if "| intake.add |" in line) == 2


def test_intake_refuses_missing_channel_or_contact(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    with pytest.raises(VidhError, match="refusing intake"):
        workflow.intake_add(root, repo="acme/widget", channel="", contact="security@acme.example")
    with pytest.raises(VidhError, match="refusing intake"):
        workflow.intake_add(root, repo="acme/widget", channel="github-pvr", contact="")
    with pytest.raises(VidhError, match="owner/name"):
        workflow.intake_add(root, repo="widget", channel="github-pvr", contact="x@y.z")


def test_unknown_target_and_finding_errors(tmp_path):
    root = tmp_path / "ws"
    config.init_workspace(root)
    with pytest.raises(VidhError, match="not found"):
        config.resolve_target(root, "nope/nothing")
    support.start_audit(root)
    with pytest.raises(VidhError, match="not found"):
        config.finding_path(config.resolve_target(root, support.REPO), "FIND-widget-999")
