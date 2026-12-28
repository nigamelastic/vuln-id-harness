"""SQLite ledger (projection of state) + append-only event log."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .journal import append_journal
from .schemas import CardOutcome, ChainRecord, FindingMeta, Intake
from .textutil import now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS targets (
  repo TEXT PRIMARY KEY,
  slug TEXT UNIQUE,
  url TEXT,
  disclosure_channel TEXT,
  contact TEXT,
  policy_url TEXT,
  cvss_version TEXT,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS audits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT,
  audit_commit TEXT,
  latest_tag TEXT,
  status TEXT,
  started_at TEXT,
  finished_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  repo TEXT,
  audit_id INTEGER,
  status TEXT,
  class TEXT,
  component TEXT,
  confidence TEXT,
  cvss TEXT,
  file_path TEXT,
  advisory_url TEXT,
  external_state TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS gate_verdicts (
  finding_id TEXT,
  gate TEXT,
  verdict TEXT,
  evidence TEXT,
  recorded_at TEXT,
  PRIMARY KEY (finding_id, gate)
);
CREATE TABLE IF NOT EXISTS card_outcomes (
  audit_id INTEGER,
  card_id TEXT,
  result TEXT,
  reason TEXT,
  surfaces_json TEXT,
  variants_json TEXT,
  PRIMARY KEY (audit_id, card_id)
);
CREATE TABLE IF NOT EXISTS chains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT,
  finding_ids_json TEXT,
  links_json TEXT,
  end_state_impact TEXT,
  combined_cvss TEXT,
  verified INTEGER,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT,
  actor TEXT,
  action TEXT,
  repo TEXT,
  ref TEXT,
  detail_json TEXT
);
CREATE TABLE IF NOT EXISTS audit_queue (
  repo TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'queued',
  worker TEXT,
  claimed_at TEXT,
  added_at TEXT,
  note TEXT
);
CREATE TABLE IF NOT EXISTS agent_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT,
  role TEXT,
  task_ref TEXT,
  status TEXT,
  started_at TEXT,
  finished_at TEXT,
  exit_code INTEGER,
  detail TEXT,
  brief_path TEXT,
  artifact_path TEXT,
  stdout TEXT,
  ingested_at TEXT
);
"""

# Additive migrations for databases created by earlier versions (table -> column -> DDL type).
_MIGRATIONS: dict[str, dict[str, str]] = {
    "findings": {"advisory_url": "TEXT", "external_state": "TEXT"},
    "agent_runs": {
        "brief_path": "TEXT",
        "artifact_path": "TEXT",
        "stdout": "TEXT",
        "ingested_at": "TEXT",
    },
}


def _ensure_columns(conn: sqlite3.Connection, table: str, columns: dict[str, str]) -> list[str]:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    added: list[str] = []
    for name, ddl in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
            added.append(name)
    return added


def connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        for table, columns in _MIGRATIONS.items():
            _ensure_columns(conn, table, columns)
        conn.commit()


def upsert_target(conn: sqlite3.Connection, intake: Intake, slug: str) -> None:
    conn.execute(
        """
        INSERT INTO targets (repo, slug, url, disclosure_channel, contact, policy_url, cvss_version, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(repo) DO UPDATE SET
          slug=excluded.slug, url=excluded.url, disclosure_channel=excluded.disclosure_channel,
          contact=excluded.contact, policy_url=excluded.policy_url, cvss_version=excluded.cvss_version
        """,
        (
            intake.target.repo,
            slug,
            intake.target.url,
            intake.disclosure.channel,
            intake.disclosure.contact,
            intake.disclosure.policy_url,
            intake.disclosure.cvss_version,
            now_iso(),
        ),
    )
    conn.commit()


def create_audit(conn: sqlite3.Connection, repo: str, audit_commit: str, latest_tag: str) -> int:
    cur = conn.execute(
        "INSERT INTO audits (repo, audit_commit, latest_tag, status, started_at) VALUES (?, ?, ?, ?, ?)",
        (repo, audit_commit, latest_tag, "running", now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def current_audit(conn: sqlite3.Connection, repo: str) -> sqlite3.Row | None:
    row = conn.execute("SELECT * FROM audits WHERE repo=? ORDER BY id DESC LIMIT 1", (repo,)).fetchone()
    return row


def set_audit_status(conn: sqlite3.Connection, repo: str, status: str) -> None:
    audit = current_audit(conn, repo)
    if not audit:
        return
    finished = now_iso() if status == "complete" else None
    conn.execute("UPDATE audits SET status=?, finished_at=? WHERE id=?", (status, finished, audit["id"]))
    conn.commit()


def upsert_card_outcome(conn: sqlite3.Connection, audit_id: int, outcome: CardOutcome) -> None:
    conn.execute(
        """
        INSERT INTO card_outcomes (audit_id, card_id, result, reason, surfaces_json, variants_json)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(audit_id, card_id) DO UPDATE SET
          result=excluded.result, reason=excluded.reason,
          surfaces_json=excluded.surfaces_json, variants_json=excluded.variants_json
        """,
        (
            audit_id,
            outcome.card,
            outcome.result or "",
            outcome.reason,
            json.dumps(outcome.surfaces),
            json.dumps(outcome.variants),
        ),
    )
    conn.commit()


def upsert_finding(
    conn: sqlite3.Connection, repo: str, audit_id: int | None, meta: FindingMeta, file_path: str
) -> None:
    conn.execute(
        """
        INSERT INTO findings
          (id, repo, audit_id, status, class, component, confidence, cvss, file_path,
           advisory_url, external_state, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          repo=excluded.repo, audit_id=excluded.audit_id, status=excluded.status, class=excluded.class,
          component=excluded.component, confidence=excluded.confidence, cvss=excluded.cvss,
          file_path=excluded.file_path, advisory_url=excluded.advisory_url,
          external_state=excluded.external_state, updated_at=excluded.updated_at
        """,
        (
            meta.id,
            repo,
            audit_id,
            meta.status,
            meta.cls,
            meta.component,
            meta.confidence,
            meta.cvss,
            file_path,
            meta.advisory_url,
            meta.external_state,
            meta.created_at or now_iso(),
            meta.updated_at or now_iso(),
        ),
    )
    conn.commit()


def record_gates(
    conn: sqlite3.Connection, finding_id: str, gates: dict[str, str | None], evidence: dict[str, str]
) -> None:
    ts = now_iso()
    for gate, verdict in gates.items():
        conn.execute(
            """
            INSERT INTO gate_verdicts (finding_id, gate, verdict, evidence, recorded_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(finding_id, gate) DO UPDATE SET
              verdict=excluded.verdict, evidence=excluded.evidence, recorded_at=excluded.recorded_at
            """,
            (finding_id, gate, verdict or "", evidence.get(gate, ""), ts),
        )
    conn.commit()


def add_chain(conn: sqlite3.Connection, record: ChainRecord) -> int:
    cur = conn.execute(
        """
        INSERT INTO chains (repo, finding_ids_json, links_json, end_state_impact, combined_cvss, verified, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.target,
            json.dumps(record.finding_ids),
            json.dumps([link.model_dump() for link in record.links]),
            record.end_state_impact,
            record.combined_cvss,
            1 if record.verified else 0,
            now_iso(),
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def list_chains(conn: sqlite3.Connection, repo: str) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM chains WHERE repo=? ORDER BY id", (repo,)).fetchall())


def add_event(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    repo: str = "-",
    ref: str = "-",
    detail: dict[str, Any] | str = "",
) -> None:
    detail_json = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True, default=str)
    conn.execute(
        "INSERT INTO events (ts, actor, action, repo, ref, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
        (now_iso(), actor, action, repo, ref, detail_json),
    )
    conn.commit()


def list_findings(conn: sqlite3.Connection, repo: str) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM findings WHERE repo=? ORDER BY id", (repo,)).fetchall())


def list_events(conn: sqlite3.Connection, repo: str) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM events WHERE repo=? ORDER BY id", (repo,)).fetchall())


def record_audit_event(
    root: Path,
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    repo: str,
    ref: str,
    detail: str = "",
    journal_path: Path | None = None,
) -> None:
    """Journal to the target (or global) markdown journal and to the SQLite events table."""
    add_event(conn, actor=actor, action=action, repo=repo, ref=ref, detail=detail)
    jpath = journal_path or (Path(root) / "journal.md")
    append_journal(jpath, actor=actor, action=action, target=repo, ref=ref, detail=detail)


# --------------------------------------------------------------------------- audit queue


def queue_add(conn: sqlite3.Connection, repo: str, note: str = "") -> str:
    """Enqueue a target; returns the resulting status. Existing entries keep their status."""
    row = conn.execute("SELECT status FROM audit_queue WHERE repo=?", (repo,)).fetchone()
    if row:
        return str(row["status"])
    conn.execute(
        "INSERT INTO audit_queue (repo, status, added_at, note) VALUES (?, 'queued', ?, ?)",
        (repo, now_iso(), note),
    )
    conn.commit()
    return "queued"


def queue_list(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM audit_queue ORDER BY added_at, repo").fetchall())


def queue_claim_next(conn: sqlite3.Connection, worker: str) -> sqlite3.Row | None:
    """Atomically claim the oldest queued target (BEGIN IMMEDIATE prevents double-claim)."""
    prev_isolation = conn.isolation_level
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM audit_queue WHERE status='queued' ORDER BY added_at, repo LIMIT 1").fetchone()
        if row is None:
            conn.execute("COMMIT")
            return None
        conn.execute(
            "UPDATE audit_queue SET status='claimed', worker=?, claimed_at=? WHERE repo=? AND status='queued'",
            (worker, now_iso(), row["repo"]),
        )
        claimed = conn.execute("SELECT * FROM audit_queue WHERE repo=?", (row["repo"],)).fetchone()
        conn.execute("COMMIT")
        return claimed
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.isolation_level = prev_isolation


def queue_release(conn: sqlite3.Connection, repo: str, *, complete: bool = False) -> bool:
    new_status = "done" if complete else "queued"
    cur = conn.execute(
        "UPDATE audit_queue SET status=?, worker=NULL, claimed_at=NULL WHERE repo=? AND status != 'done'",
        (new_status, repo),
    )
    conn.commit()
    return cur.rowcount > 0


# --------------------------------------------------------------------------- agent runs


def start_agent_run(conn: sqlite3.Connection, repo: str, role: str, task_ref: str) -> int:
    cur = conn.execute(
        "INSERT INTO agent_runs (repo, role, task_ref, status, started_at) VALUES (?, ?, ?, 'running', ?)",
        (repo, role, task_ref, now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def finish_agent_run(
    conn: sqlite3.Connection,
    run_id: int,
    *,
    status: str,
    exit_code: int | None,
    detail: str = "",
    brief_path: str | None = None,
    artifact_path: str | None = None,
    stdout: str | None = None,
) -> None:
    conn.execute(
        "UPDATE agent_runs SET status=?, exit_code=?, detail=?, finished_at=?, "
        "brief_path=?, artifact_path=?, stdout=? WHERE id=?",
        (status, exit_code, detail, now_iso(), brief_path, artifact_path, stdout, run_id),
    )
    conn.commit()


def get_agent_run(conn: sqlite3.Connection, run_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM agent_runs WHERE id=?", (run_id,)).fetchone()


def mark_agent_run_ingested(conn: sqlite3.Connection, run_id: int) -> None:
    conn.execute("UPDATE agent_runs SET ingested_at=? WHERE id=?", (now_iso(), run_id))
    conn.commit()


def list_agent_runs(conn: sqlite3.Connection, repo: str) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM agent_runs WHERE repo=? ORDER BY id", (repo,)).fetchall())


def list_recent_agent_runs(conn: sqlite3.Connection, limit: int = 10) -> list[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM agent_runs ORDER BY id DESC LIMIT ?", (max(1, limit),)).fetchall())


def mark_stale_agent_runs(conn: sqlite3.Connection, repo: str, *, older_than_sec: int = 3600) -> int:
    """Mark running agent runs started more than *older_than_sec* ago as stale (kill/mark-stale path)."""
    from datetime import UTC, datetime, timedelta

    cutoff = (datetime.now(UTC) - timedelta(seconds=older_than_sec)).replace(microsecond=0).isoformat()
    cur = conn.execute(
        "UPDATE agent_runs SET status='stale', finished_at=?, "
        "detail=COALESCE(NULLIF(detail,''), 'marked stale: exceeded wall-time budget') "
        "WHERE repo=? AND status='running' AND started_at < ?",
        (now_iso(), repo, cutoff),
    )
    conn.commit()
    return int(cur.rowcount)
