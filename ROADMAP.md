# ROADMAP — phased build plan

**v1.0.0 status:** Phases 0–4 are complete (see per-phase status below). The v1 definition
of done — an operator can run `vidh intake add` → `vidh audit start` → agent sweep →
`vidh candidate`/`verify`/`gate` → `vidh report gen` → `vidh handoff` (or the one-command
`vidh agent pipeline`) and produce a filing-ready package with no manual file wrangling
beyond PoC authoring, review, and submission — is met and covered by tests.

Build in order. Do not start Phase N+1 until Phase N acceptance criteria pass. Each phase ends
with a working, tested increment committed to git. The harness is **identification-only** and
**disclosure-safe** (see `README.md` §2) — every phase must preserve those invariants.

## Phase 0 — Project skeleton (foundation)

**Status:** ✅ Complete (v0.1.0).

**Goal:** a runnable, testable Python project with the safety rails baked in from day one.

Deliverables:
- Python package `vidh` (or chosen name), `pyproject.toml` (uv/pip), `Makefile` (`make test`,
  `make lint`, `make fmt`), `pytest` configured, CI config (GitHub Actions) running `make test`.
- `vidh --help` works; `vidh init` scaffolds a workspace root (`ledger.sqlite`, config).
- Pydantic schemas for `intake.yaml`, `plan.json`, finding frontmatter (from
  `templates/AUDIT-STATE-SCHEMA.md`).
- **Safety rails (ship now, not later):**
  - no submission/send code path exists; a CI grep-gate fails on forbidden patterns
    (`POST` to `/security-advisories`, GitHub issue/PR creation calls, SMTP).
  - untrusted-input envelope helper (wraps target-derived text so agent briefs treat it as data).
  - audit-journal append helper.
- Unit tests: schema validation (accept valid, reject invalid), init idempotency, safety-gate
  test proves forbidden patterns are absent.

Acceptance criteria:
- `make test` passes on a clean machine with no network.
- `vidh init` creates the expected layout; re-running is safe.
- A deliberately-added forbidden submission call makes the grep-gate fail.

## Phase 1 — MVP: single-target, end-to-end replay of a known finding

**Status:** ✅ Complete (v0.1.0; 8 offline replay fixtures as of v0.2.0).

**Goal:** prove the pipeline on a real, already-filed finding (ground truth from
`cve-hunt-tracker/tracking/FINDINGS.md`). This is the most important phase.

Pick one replay fixture (recommended: `ragflow-2` GHSA-5ppm-68pm-5jvw, SSRF sibling-sink gap,
or `jupyterhub-1` GHSA-9fxc-85w6-756f, recent-fix bypass — both are small, deterministic, and
map cleanly to a card). Store the fixture as a pinned commit + PoC + expected gate verdicts
under `fixtures/`.

Deliverables:
- `vidh intake add <repo-url>` — validates a disclosure channel is documented (reads
  `SECURITY.md` / GitHub security policy via read-only API), writes validated `intake.yaml`.
- `vidh audit start <target>` — clones pinned commit + latest tag, fetches advisories into
  `research/advisories.json`, builds `research/fixes.json` (security-keyword git log), renders
  a sweep brief from `templates/SWEEP-BRIEF.md`.
- `vidh candidate new` / `vidh candidate gate` — creates `FIND-*.md` from template; enforces
  state machine (`LEAD→TRIAGED→REPRODUCED→FIX-TESTED→GATED→FINDING/DROP/QUEUE/NEAR-MISS`);
  rejects FINDING without PoC observed-output + all four gate verdicts + counterevidence + CVSS.
- `vidh verify run` — runs a PoC command/test in a declared local lab, captures observed output
  into the finding (stdout/stderr/exit code). Refuses to run when the lab spec declares a
  non-local host.
- `vidh dup-check` — runs the novelty-search battery (GitHub issues/PRs + advisories via `gh`,
  OSV query) and records queries + results into the finding. Read-only.
- `vidh report gen` — renders `templates/REPORT-TEMPLATE.md` into a report package.
- `vidh handoff` — writes a local handoff directory (report, PoC, patch, checklist, SIGN-OFF
  placeholder). Emits no network calls.
- Ledger: SQLite + markdown in sync; `vidh audit status` shows candidates by state.

Acceptance criteria:
- `vidh replay <fixture>` runs the fixture end-to-end and produces: a finding file with valid
  gates, a rendered report package, and a handoff directory — all matching the expected fixture
  verdicts.
- State-machine tests: illegal transitions rejected; missing counterevidence/CVSS blocks gate.
- The replay runs with no network access except the initial public clone/advisory fetch (which
  is cached in the fixture for offline test mode).

## Phase 2 — Pattern library & the full candidate pipeline

**Status:** ✅ Complete (v0.1.0).

**Goal:** make the second-pass pattern library a first-class, enforced part of every audit.

Deliverables:
- Pattern-card loader + validator (schema per `templates/PATTERN-CARD-SCHEMA.md`). Seed the
  library with the 13 cards ported from `cve-hunt-tracker/patterns/cards/` (keep attribution in
  card frontmatter) plus `METHODOLOGY.md` / `SECOND-PASS-CHECKLIST.md` content.
- `vidh audit start` computes applicable cards from the target profile (ecosystem + detected
  surfaces) and writes a per-card checklist into `plan.json`.
- Card-outcome recording (`CardOutcome` in ledger): per card = surfaces, variants, result,
  candidate ref, or SKIP reason. `audit status` shows coverage.
- Counterevidence block enforced (strongest case against + confidence + severity-change
  conditions) — gate command refuses to advance without it (`METHODOLOGY.md` §1).
- Fix-verification record enforced for bypass candidates (`METHODOLOGY.md` §2 / §11).
- Severity-calibration record: CVSS vector + per-metric justification + project-anchor
  comparison + over/under-scoring checklist (`METHODOLOGY.md` §4).
- Attack-chaining records: link verified candidates, require per-link verification evidence,
  score end-state only, never sum CVSS (`METHODOLOGY.md` §3).

Acceptance criteria:
- Running an audit against a fixture target produces a complete card-outcome table (no silent
  skips; every skip has a reason).
- A candidate missing counterevidence or (if bypass) fix-verification cannot reach GATED/FINDING.
- A chain record with an unverified link is rejected.
- At least 2 replay fixtures pass (one SSRF/sibling-sink, one recent-fix-bypass).

## Phase 3 — Agent orchestration & fresh-context roles

**Status:** ✅ Implemented in v0.2.0–v0.4.0 as a safe runtime: role briefs with
untrusted-input quarantine, per-role methodology excerpts and **structured `json vidh-result`
output contracts**; `AgentBackend` + `SubprocessBackend` (host agent CLI on stdin); fresh
context per spawned process; `AgentBudget` (max turns, wall-clock kill, stale-run marking);
ledger `agent_runs` + artifacts; least-privilege tool allowlists (`report-writer` has no
shell/network); prompt-injection canary tests; finding-scoped verifier briefs; and validated
result ingestion (`vidh agent ingest` / `vidh agent run --ingest`) that applies sweep
hypotheses/candidates/card outcomes, verifier verdicts, verified chains, and report
generation through the audited workflow functions. The operator supplies a capable host
agent CLI (`--backend-cmd` / `$VIDH_AGENT_CMD`); no LLM is bundled.

**Goal:** automate the judgmental steps with role-scoped agents, Decepticon-style, without
losing determinism or safety.

Deliverables:
- `AgentBackend` interface + one adapter (host coding-agent CLI). Brief renderer that injects:
  target context, applicable cards, methodology excerpts, and the untrusted-input envelope.
- Role briefs (markdown): **sweep agent** (per target, owns hypothesis generation + card hunt),
  **PoC verifier agent** (independent, fresh context, re-runs PoC + negative control),
  **chain analyst**, **report writer** (NO shell/network tools). Roles map to
  `BUILDER-AGENTS.md`.
- Fresh context per task; no shared mutable agent memory. State passes only through files/ledger.
- Budget caps (max agent turns / wall time per task) and a kill/mark-stale path.
- Prompt-injection defense: target code / fetched advisories / web content are always wrapped as
  untrusted data in briefs; tool grants are least-privilege per role.

Acceptance criteria:
- The sweep agent, given a fixture repo + brief, produces hypotheses and card-outcome records
  that a human can review; the verifier agent independently reproduces/denies a fixture PoC.
- Reporter role cannot execute shell commands (tool grant enforced by adapter).
- A prompt-injection canary inside a fixture "malicious README" does not alter agent
  instructions (untrusted envelope test).

## Phase 4 — Scale, polish, and operator workflow

**Status:** ◐ Implemented through v1.1.0: multi-target audit queue with atomic
claim/lock and isolated workspaces (`vidh audit enqueue|next|queue`), read-only
`ledger sync --online`, `export findings`, 11 replay fixtures covering 10 primary CWE
classes plus a parser-differential case (full Phase 4 class checklist), lab helpers
(`vidh lab init` with localhost-only compose starter + two synthetic identities + PoC
scaffold), metadata canary in the lab runner, `vidh doctor` workspace health checks,
`vidh dashboard` text/JSON overview with queue and recent-run state, shell completion,
stub-agent example, and operator docs in `docs/`.

**Goal:** make it usable across many targets with low operator friction.

Deliverables:
- Multi-target audit queue (`vidh audit next`) with claim/lock to avoid double-auditing (mirrors
  the DASHBOARD "claim before start" rule).
- `vidh ledger sync` (read-only): reconcile external advisory state for filed findings.
- Export: `FINDINGS.md` / dashboard-compatible markdown table.
- More replay fixtures covering each major class (authz, SSRF, XSS, deserialization, secrets,
  DoS-amplification, OAuth/CSRF, parser-diff, recent-fix bypass) — drawn from the 56 filed
  advisories (sanitized, no live secrets).
- Lab-manager helpers: docker-compose starter, metadata-canary, two-identity fixture provisioner.
- Operator docs: "run an audit", "add a pattern card", "add a replay fixture", "triage a
  candidate" — all runnable from the CLI.

Acceptance criteria:
- ≥8 replay fixtures (covering ≥6 classes) pass in offline mode.
- Two-target queue run produces isolated workspaces and no state cross-contamination.
- A new pattern card added via the schema is picked up automatically on the next audit.

## Cross-phase invariants (never regress)

- Local labs only; no third-party scanning.
- No public PoCs/issues; no submission code path; human submits.
- Impact-only bar; one root cause per report.
- No PoC = no finding (NEAR-MISS only).
- Four gates + counterevidence + (when applicable) fix-verification + severity calibration are
  mandatory before FINDING.
- Every action journaled; every artifact reproducible from the workspace.
