# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.2.5] — 2027-01-02

### Added

- `vidh export findings` includes a Learnings section by default (`--no-learnings` to omit).
- Dependabot config and CODEOWNERS.
- `make smoke` / `scripts/smoke_e2e.sh` end-to-end local smoke flow.

### Fixed

- `export_findings_markdown` test made stable with auto-recorded learnings.

## [1.2.4] — 2027-01-01

### Fixed

- Novelty check/gate now accepts the literal `"none"` for `Matches found` (end-to-end smoke-run friction).

## [1.2.3] — 2027-01-01

### Added

- `vidh agent check-result --role ... --file ...` validates a structured result (raw JSON or fenced block) without mutating a workspace.
- `vidh dashboard` shows per-target next-action hints.

## [1.2.2] — 2027-01-01

### Changed

- Terminal candidate outcomes (FINDING/DROP/QUEUE/NEAR-MISS/DUPLICATE/KNOWN) are now auto-recorded into workspace learnings memory (best-effort), so real exercises feed future briefs without manual bookkeeping.

## [1.2.1] — 2027-01-01

### Added

- **Workspace learnings memory:** `vidh learn add/list` records confirmed/false-positive/duplicate/near-miss/note lessons in global and per-target `LEARNINGS.md`; recent learnings are included in agent briefs and shown in `vidh dashboard`.
- **Architecture & data-flow diagrams (Archify):** delivered showcase diagrams in `docs/diagrams/` and linked from README.
- README clarified what vidh is, what it can/cannot identify, and how patterns/memory/multi-repo orchestration work.

## [1.2.0] — 2026-12-29

### Added

- **Manual agent-result ingestion (no backend CLI required):** `vidh agent ingest <target> --role <role> --file <path|->` validates and applies a structured result from a raw JSON file or a fenced `json vidh-result` block, through the same audited workflow functions as run-based ingestion.

### Changed

- `parse_agent_result` now accepts a raw JSON object when no fenced block is present (friendlier for manual/file workflows).

## [1.1.1] — 2026-12-28

### Changed

- PyPI packaging metadata: license, authors, classifiers, keywords, project URLs.
- Version aligned with the shipped 1.1.x operator-experience line.

## [1.0.0] — 2026-12-28

First stable release. All roadmap phases (0–4) are complete: an operator can go from
`vidh intake add` → `vidh audit start` → agent sweep (`vidh agent pipeline`) →
`vidh verify run` / `vidh candidate gate` → `vidh report gen` → `vidh handoff` with only
PoC authoring, review, and submission left manual.

### Added

- **`vidh agent pipeline <target> [--verify] [--report]`**: one-command orchestration —
  sweep agent task + structured-result ingestion, then (with `--verify`) per-candidate
  local lab verification (`vidh verify run` where a lab is staged) followed by a
  finding-scoped poc-verifier agent task with verdict ingestion, and (with `--report`) a
  report-writer task for FINDING candidates. Per-candidate failures are recorded in the
  JSON summary without aborting the rest; a failed sweep aborts with exit 1. The pipeline
  never auto-gates (four-gate `candidate gate` remains an explicit operator action).
- Tests for the pipeline with a role-dispatching fake host agent (sweep-only, verify +
  confirmed/denied verdicts, sweep-failure abort, report-skip) plus a CLI end-to-end stub
  test — 202 tests total.

## [0.4.0] — 2026-12-28

### Added

- **Structured agent result contract + validated ingestion** (closes the Phase 3 automation
  loop):
  - Every role brief now ends with a `## Required output contract` section containing a
    `json vidh-result` JSON template (sweep: hypotheses/candidates/card outcomes; verifier:
    finding verdict + reproduces/control_safe/notes; chain-analyst: verified chains;
    report-writer: report finding ids).
  - Strict pydantic schemas `SweepAgentResult`, `VerifierAgentResult`, `ChainAgentResult`,
    `ReportAgentResult` (`AGENT_RESULT_MODELS`); extraction takes the last
    ```` ```json vidh-result ```` block only.
  - `vidh agent ingest <target> <run-id>` and `vidh agent run ... --ingest` apply results
    through the same audited workflow functions as the CLI: candidates created via
    `candidate_new` (auto `TRIAGED` when a summary is present), card outcomes via
    `audit_card`, verifier verdict recorded into the finding without advancing state,
    chains via `chain_add`, reports via `report gen` (FINDING-only, one-root-cause guard).
  - Pre-validation before mutation (unknown cards, unknown refs, duplicate cards/refs,
    `PASS` without candidate ref, `SKIP` without reason all reject the whole result with
    nothing changed); only `completed` runs can be ingested; ingestion is single-use and
    journaled (`agent.ingest`, `agent.ingest.verdict`, run id attached).
- **`vidh agent run --finding <id>`** includes the candidate finding quarantined in the
  brief (plus lab/verify/gate paths) for verifier/chain tasks.
- **`vidh candidate new --attacker-gain`** flag; `agent_runs` ledger columns
  `brief_path`, `artifact_path`, `stdout`, `ingested_at`; additive `init_db` migrations for
  databases created by earlier versions; agent runs listing shows `ingested=yes|no`.
- **CI matrix** across Python 3.11 / 3.12 / 3.13 plus a **release workflow** that builds
  sdist+wheel and publishes a GitHub Release on `v*` tags.
- `docs/agent-orchestration.md` (roles, grants, JSON contracts, ingestion rules, budgets).

### Changed

- Version bumped to 0.4.0; README, operator docs and ROADMAP status updated.

## [0.3.0] — 2026-12-28

### Added

- **Three more replay fixtures** (11 total, 10 primary CWE classes + parser-differential):
  `label-studio-3-asyncpage-upload-xss` (CWE-79 stored XSS — incomplete sandbox-fix bypass),
  `pypdf-1-xform-budget-amplification` (CWE-400/407 amplified DoS; deterministic
  budget-arithmetic replica with no real allocation/CPU burn), and
  `ragflow-1-exesql-dsn-injection` (CWE-918/88 parser-differential DSN injection across
  MySQL/PostgreSQL/MSSQL; local parsing replica, no sockets). The Phase 4 class checklist
  (authz/IDOR, SSRF, XSS, deserialization, secrets, DoS amplification, OAuth/CSRF, parser
  differential, path traversal, open redirect, recent-fix bypass) is now covered.
- **Methodology excerpts in agent briefs**: every role brief now embeds the authoritative
  methodology excerpts for its role (sweep: bypass mining + four gates + counterevidence;
  verifier: PoC verification loop + fix-verification + confidence calibration; chain
  analyst: chaining rules; report writer: handoff/honesty rules) plus the common golden
  rules and impact-only bar. `include_methodology=False` opts out.
- **Finding-scoped role briefs**: `vidh brief render <target> --role ... --finding <id>`
  includes the candidate finding file quarantined in an untrusted-data envelope plus
  lab/verify/gate paths, writing `briefs/<role>-<id>.md`.
- **`vidh doctor`**: read-only environment/workspace health check — Python version, git,
  gh (warnings when optional tooling is missing), `VIDH_AGENT_CMD`, safety grep-gate,
  workspace initialization + writability, ledger `quick_check` + required tables,
  pattern-library validation, target count, and finding-file parseability. Exits non-zero
  on failures; `--json` for tooling.

### Changed

- Sweep briefs written by `vidh audit start` now include the sweep methodology excerpts.
- Version bumped to 0.3.0; README/fixtures docs updated for 11 fixtures and `doctor`.

## [0.2.0] — 2026-12-28

### Added

- **Multi-target audit queue with claim/lock**: `vidh audit enqueue <repo>`,
  `vidh audit next [--worker] [--offline]`, `vidh audit queue [--release|--complete]`.
  Claims are atomic (`BEGIN IMMEDIATE`), target isolation is per-workspace, and a claim whose
  `audit start` fails is released back to the queue.
- **Agent runner**: `vidh agent run <target> --role <role> [--backend-cmd ...]` with
  wall-clock/turn budgets (`AgentBudget`), sanitized brief handoff on stdin, run ledger
  (`agent_runs`), per-run artifact (`agent_runs/run-<id>.md`), timed-out kill handling, and
  stale-run marking (`vidh agent runs --mark-stale N`). Explicit least-privilege tool
  allowlist per role (`assert_tool_allowed`); `report-writer`/`chain-analyst` have no
  shell/network. `vidh agent grants` shows grants.
- **Lab helpers** (`vidh lab init <target> <id> [--compose]`): scaffolds PoC README, sample
  `lab.example.json`, two synthetic identities in different tenants (`identities.json`,
  random local-only credentials), and an optional localhost-bound `docker-compose.yml`
  starter.
- **Richer read-only ledger sync**: findings may carry `advisory_url`; `vidh ledger sync
  --online` resolves the GHSA id via `gh api --method GET` and records `external_state`
  (state/cve/severity) in finding frontmatter + ledger (errors captured per finding).
- **Six new offline replay fixtures** (8 total, 8 primary CWE classes): authentik proxy
  header spoofing (CWE-345), ComfyUI dataset `filename_prefix` traversal (CWE-22,
  incomplete fix of CVE-2026-92816), Label Studio task-data password read-back
  (CWE-200/522), SGLang Magi2 checkpoint pickle RCE (CWE-502, harmless marker payload),
  Khoj magic-link login CSRF (CWE-352), InvokeAI private style-preset IDOR (CWE-639/863).
- **Operator docs**: `docs/run-an-audit.md`, `docs/triage-a-candidate.md`,
  `docs/add-a-pattern-card.md`, `docs/add-a-replay-fixture.md`.
- Tests expanded to cover queue concurrency/isolation, agent runner budgets/timeouts/stale
  handling, tool policy, untrusted excerpt quarantine through the runner, lab scaffolding,
  ledger sync, new CLI commands, and all 8 replay fixtures.

### Changed

- README rewritten to be more approachable (plain-language overview, quickstart, workflow
  walkthrough, status, reference links).
- `findings` schema/ledger gained `advisory_url` and `external_state` columns.
- Version bumped to 0.2.0.

## [0.1.0] — 2026-12-28

Initial implementation of the specification in this repository (Phases 0–2 complete,
Phase 3–4 scaffolding).

### Added

- **Phase 0 — foundation**: `vidh` Python package (CLI via typer), pydantic v2 schemas for
  intake/plan/finding frontmatter/chains, SQLite ledger + append-only markdown journal,
  workspace scaffold (`vidh init`), untrusted-input envelope helper, static safety
  grep-gate (`vidh safety check`) enforced in CI, and pytest suite.
- **Phase 1 — MVP pipeline**: intake with disclosure-channel validation, offline/online
  acquisition (pinned clone, published advisories, security-fix git log, surface
  detection), candidate files (`FIND-*.md` frontmatter + template sections), strict state
  machine, local lab runner with sanitized child environment + localhost-only egress
  proxy/canary, PoC evidence capture, offline/online duplicate check battery, four-gate
  evaluation with counterevidence + CVSS calibration + novelty + verifier verdict, report
  generation (10 sections), one-root-cause guard, human handoff packages (never submits;
  no `SIGNED-OFF` creation), ledger sync/export, and two offline replay fixtures
  (jupyterhub-1 HTAB open-redirect bypass; ragflow-2 ScoredSwitch SSRF).
- **Phase 2 — pattern library & candidate disciplines**: 13 seed pattern cards adapted
  from `cve-hunt-tracker` (schema-validated frontmatter + nine required sections),
  surface-based applicability selection, per-card outcome tracking (`PASS`/`FAIL`/`SKIP`
  with reasons), aggregate `AUDIT-REPORT.md`, bypass fix-verification enforcement,
  severity calibration fields, and verified attack-chain records with per-link evidence.
- **Phase 3–4 (partial scaffolding)**: role briefs with least-privilege tool grants
  (`sweep`, `poc-verifier`, `chain-analyst`, `report-writer`), `AgentBackend` protocol +
  subprocess adapter, prompt-injection quarantine canary test, `ledger sync` (read-only),
  `FINDINGS.md`-style export.

### Security

- No submission/email/advisory-POST code path exists; grep-gate fails CI on forbidden
  patterns. Lab subprocesses inherit no operator secrets and run under a blocking localhost
  proxy that logs non-local egress attempts as canary hits (metadata endpoints included).
- Agent briefs quarantine target-derived excerpts in random-boundary untrusted envelopes.
