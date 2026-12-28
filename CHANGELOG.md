# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
