# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] — 2026-12-28

Initial implementation of the specification in this repository.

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

### Known limitations / not yet implemented

- Phase 3 live agent orchestration (running sweep/verifier agents end-to-end via a host
  backend) is scaffolded but not wired into automated audit runs.
- Phase 4 multi-target audit queue/claim-lock (`vidh audit next`), docker-compose lab
  helpers, two-identity fixture provisioner, and ≥8 replay fixtures are not implemented
  (2 fixtures shipped covering 2 classes).
