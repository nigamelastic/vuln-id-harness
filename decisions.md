# decisions.md — implementation notes & deviations from the spec

Append-only record of implementation decisions, per `BUILDER-AGENTS.md`.

## 2026-12-28 — Phase 0–2 build (initial)

- **Scope built**: Phase 0 (skeleton, schemas, safety rails, tests), Phase 1 (single-target
  MVP + 2 offline replay fixtures), Phase 2 (pattern library + card outcomes + candidate
  disciplines + chains). Phase 3/4 items implemented only as safe scaffolding (`brief`
  rendering, role grants, `AgentBackend`/`SubprocessBackend`, read-only `ledger sync`,
  export); multi-target queue/lock, live agent runs, and ≥8 fixtures are deferred and
  listed in `CHANGELOG.md` / `ROADMAP.md` status.
- **Finding file format**: `templates/FINDING-TEMPLATE.md` now puts machine-readable
  metadata in YAML frontmatter (as required by `templates/AUDIT-STATE-SCHEMA.md`) and keeps
  the template's markdown body sections. Extra frontmatter fields added for enforcement:
  `poc_path`, `patch_path`, `regression_result`, `verifier_verdict`, `attacker_gain`,
  `novelty_checked_at`, `bypass`, `human_override`, `created_at`, `updated_at`.
  Body section headings retain the template text (em-dash suffixes included); lookups match
  by section prefix.
- **Pattern cards**: the 13 seed cards were adapted from `cve-hunt-tracker/patterns/cards/`
  (user's own workspace) with YAML frontmatter (`id`, `title`, `cwes`, `applies_to`,
  `attack_surfaces`, `impact_gate` incl. explicit NOT/drop condition, `surface_tags`,
  `source`) and the nine required sections (added `## Evidence to capture`; renamed
  headings to the schema names). Card 13's method text lives under `## What to look for`
  with a dedicated `## Attack variants to try`. `surface_tags` encodes the second-pass
  checklist applicability table. Cards are loaded from `<workspace>/patterns/cards`
  (copied from bundled seed on `vidh init`) so new cards are picked up automatically.
- **Surface detection** is a bounded heuristic scan (≤600 files, 60 KB/file, skip dirs,
  regex per surface tag) plus explicit `--surface` flags. Heuristic only; flags exist for
  fixtures/overrides.
- **Transaction model for `candidate gate`**: `REPRODUCED -> (FIX-TESTED) -> GATED ->
  FINDING/DROP/QUEUE` in one command when patch + regression evidence are supplied. All
  validation runs before mutation; a failed gate leaves the file untouched. `FINDING`
  requires High/Medium confidence (Low-confidence can only resolve as failed gate /
  DROP/QUEUE).
- **Verifier verdict** is a required recorded text field (`verifier_verdict`) for GATED,
  standing in for the independent verifier role (Phase 3 automation not wired). Replay
  fixtures record the verifier verdict from the filed reports.
- **CVSS**: built-in validator for v3.0/v3.1 and v4.0 base metrics; metadata requires
  per-metric justification + project anchors + over/under-scoring checks in the Severity
  section.
- **Impact-only filter**: rejects empty/placeholder attacker-gain; rejects statements
  matching performance-only patterns unless an explicit amplification/OOM/memory-corruption
  term is present; requires a named security-impact term.
- **Novelty**: online battery uses `gh api --method GET` for issues/PR search and
  advisories and a read-only OSV query; offline mode requires a recorded results JSON.
  OSV's read-only query endpoint uses HTTP POST with a JSON body (via `urllib.request`),
  which is permitted by the grep-gate (the gate targets submission APIs/email, not this
  read-only query).
- **Lab manager / network guard**: no Docker requirement in MVP. `run_lab` validates the
  spec (local hosts only, no metadata endpoints, cwd/poc_path contained in workspace),
  rebuilds a minimal environment (`PATH`, `HOME`/`TMPDIR`=cwd, locale, proxy vars, spec
  `env`) so operator secrets are never inherited, and runs under an in-process blocking
  localhost proxy (`HTTP(S)_PROXY`/`ALL_PROXY` + `NO_PROXY=localhost,127.0.0.1,::1`). Any
  non-local request is refused (403) and logged as a canary hit in the ledger/journal and
  observed-output append. `{python}` in lab commands resolves to the running interpreter.
  Limitation: transitive raw-socket tools that ignore proxy env are not intercepted without
  OS sandboxing/containers — documented limitation; Docker/compose helpers deferred.
- **Headless security**: subprocess calls use argv lists (no shell), timeouts on git/gh/lab
  commands, bounded output (50 KB) and bounded file reads for surface detection. Workspace
  paths for lab cwd/poc_path are resolved and containment-checked.
- **Instance naming**: workspace target slug = repo name lowercased (e.g. `jupyterhub`),
  finding ids `FIND-<slug>-NNN`. CLI resolves targets by slug or `owner/name`.
- **Template vs code rendering**: finding and report renderers follow `templates/`
  section text; report metadata json accompanies each `REPORT.md`.
- **One-root-cause guard**: counts `Code path:` / `Root cause N:` lines in the Root cause
  section; >1 requires `--human-override 'name: reason'` (recorded in frontmatter + journal).
- **Dependencies**: `pydantic`, `pyyaml`, `typer` (runtime); `pytest`, `pytest-timeout`,
  `ruff` (dev). Python ≥3.11. No ORM/DB server; SQLite stdlib.
- **License**: Apache-2.0 (patent grant; aligns with the Decepticon-inspired architecture,
  no Decepticon code copied — clean-room). Pattern-card/fixture attribution in `NOTICE`.
- **Fixture PoCs** are self-contained sanitized replicas of the vulnerable logic (no
  network, no upstream clones); patches are the operator's real tested patches from
  `cve-hunt-tracker` for provenance.
- **CI**: GitHub Actions runs `uv sync --dev`, `make test`, ruff, and `vidh safety check`.
- **Git note**: directory was not a git repo; initialized with `main` branch, committed and
  pushed to a new public GitHub repository `nigamelastic/vuln-id-harness`.

## 2026-12-28 — v0.2.0 (Phase 3–4 continuation)

- **Audit queue**: SQLite `audit_queue` table; `queue_claim_next` uses `BEGIN IMMEDIATE` for
  atomic claim (newest queued target by `added_at` with context-managed commit) preventing
  double-auditing. `audit next` claims then starts the audit if an intake exists; if intake
  is missing the claim is kept and `needs_intake`/`next_step` is returned. A failing
  `audit start` releases the claim back to `queued`. `queue --release/--complete` manage
  ownership. Workspaces stay per-target (`workspaces/<slug>/`) so two-target queue runs are
  isolated.
- **Agent runner**: `AgentBudget(max_turns, max_wall_sec, stale_after_sec)`;
  `run_agent_task` writes `briefs/<role>-run-<id>.md` + `agent_runs/run-<id>.md`, records
  `agent_runs` rows (running/completed/failed/timed-out/stale), enforces wall-clock timeout
  via subprocess timeout (process killed), captures timeouts as `timed-out` rows rather than
  crashing, marks older running rows stale, and truncates stored stdout/stderr to 20 KB.
  `max_turns` is validated (>=1) and recorded; for the subprocess adapter one spawn is one
  turn (multi-turn loops are backend responsibility).
- **Tool policy**: `ROLE_TOOLS` allowlist enforced by `assert_tool_allowed`; the runner
  requires at least `read_file`. Grants are also embedded in the brief; external CLIs remain
  operator-supplied and must honor the declared grant (documented limitation).
- **Lab helpers**: `labkit.write_lab_scaffold` never writes `lab.json` (only
  `lab.example.json`) so a scaffold cannot be accidentally "verified"; identities use
  `secrets` random local-only credentials; compose ports bind `127.0.0.1` only.
- **Ledger sync**: `findings` table gains `advisory_url`/`external_state`; sync only
  touches findings that declare an `advisory_url`, uses read-only `gh api --method GET`,
  records errors per finding, and journals `ledger.sync`.
- **Fixtures**: 6 new sanitized fixtures (total 8, primary classes CWE-601, CWE-918,
  CWE-345, CWE-22, CWE-200/522, CWE-502, CWE-352, CWE-639/863). PoCs are self-contained
  local replicas supporting `--check-fixed`; the pickle fixture uses a harmless marker
  callable (no shell); patches are the operator's tested patches from `cve-hunt-tracker`.
- **Version**: 0.2.0; README rewritten for approachability, operator docs added under
  `docs/`.

## 2026-12-28 — v0.3.0 (class-complete fixtures, brief excerpts, doctor)

- **Fixtures (11 total)**: added XSS (label-studio-3, CWE-79 incomplete sandbox-fix bypass),
  amplified DoS (pypdf-1, CWE-400/407 budget multiplication) and parser-differential
  (ragflow-1, CWE-918/88 ExeSQL DSN injection). pypdf DoS PoC is a deterministic
  budget-arithmetic model using the filed finding's measured figures (no real allocation or
  CPU burn). pypdf patch file is a clearly-labeled proposed fix sketch validated in the
  replica (`--check-fixed`), not an upstream-tested diff; label-studio-3 and ragflow-1
  patches are the operator's tested patches from `cve-hunt-tracker`. ragflow-1 PoC is a
  pure DSN-builder/parser model (no sockets). All new PoCs support `--check-fixed`.
- **Briefs**: `briefs.py` now embeds per-role methodology excerpts (common golden rules +
  role-specific excerpts copied from METHODOLOGY.md) by default (`include_methodology`
  opt-out). `workflow.render_brief(..., finding_id=...)` wraps the candidate finding file in
  the untrusted-data envelope and appends trusted paths (lab.json, verify/gate commands),
  writing `briefs/<role>-<finding_id>.md`. CLI: `vidh brief render --finding ID`.
- **Doctor**: `doctor.run_doctor` performs read-only checks (Python, git/gh presence as
  warn, agent backend env, safety grep-gate over package, workspace init/writability,
  ledger quick_check + required tables incl. audit_queue/agent_runs, pattern-library
  validation, target count, finding parseability). Failures exit non-zero; optional tools
  are warnings only.
- **Version**: 0.3.0.

## 2026-12-28 — v0.4.0 (structured agent result ingestion + CI matrix + release workflow)

- **Structured agent output contract**: agents finish with exactly one fenced
  ` ```json vidh-result ` block; extraction picks the *last* matching block and ignores plain
  `json` blocks. `AGENT_RESULT_MODELS` maps role → pydantic model (`sweep` →
  `SweepAgentResult`, `poc-verifier` → `VerifierAgentResult`, `chain-analyst` →
  `ChainAgentResult`, `report-writer` → `ReportAgentResult`). Parse-time validators reject
  PASS-without-refs, SKIP-without-reason, unknown refs, duplicate refs/cards, confirmed
  without `reproduces=true`, placeholder notes, unverified chain links, invalid CVSS.
- **Ingestion** (`agent_ingest.ingest_agent_run`): run must exist for the target repo, be
  `completed`, and not previously ingested (`agent_runs.ingested_at`). Sweep pre-validates
  card ids against the workspace library before any side effect; candidates are created via
  `candidate_new` (auto-advance to TRIAGED via `candidate_advance` when a summary exists),
  card outcomes via `audit_card`, hypotheses merged into the plan (update by id, append with
  generated H-NN). Verifier verdict is written into `verifier_verdict` (run id included, no
  status change; terminal candidates reject). Chains call `chain_add`; reports call
  `report.generate_report` after pre-checking every id is FINDING. All ingestion events are
  journaled.
- **Ledger**: `agent_runs` gains `brief_path`, `artifact_path`, `stdout` (capped 20 KB),
  `ingested_at`. `init_db` applies additive column migrations for DBs created by older
  versions (findings.advisory_url/external_state, agent_runs.*).
- **CLI**: `vidh agent run --finding ID --ingest`, `vidh agent ingest <target> <run-id>`
  (accepts `run-N` or `N`), `vidh candidate new --attacker-gain`.
- **CI / release**: CI matrix over Python 3.11/3.12/3.13 (ubuntu); new `release.yml` builds
  sdist+wheel on `v*` tags and creates a GitHub Release with artifacts via `gh release
  create` (uses GITHUB_TOKEN; not an advisory submission path).
- **Docs**: `docs/agent-orchestration.md` added; README/run-an-audit/ROADMAP updated.
- **Version**: 0.4.0.

## 2026-12-28 — v1.0.0 (agent pipeline, first stable release)

- **`workflow.run_agent_pipeline`**: chains `run_agent_task(sweep)` + ingestion, then
  (optional `--verify`) per-candidate lab verification via `verify_candidate` (only when
  `labs/<id>/lab.json` exists and the candidate is TRIAGED/REPRODUCED/FIX-TESTED) and a
  finding-scoped `poc-verifier` task + verdict ingestion (only when REPRODUCED/FIX-TESTED),
  then (optional `--report`) a `report-writer` task for FINDING candidates. Per-candidate
  failures are recorded in the summary (`verify_error`, `verifier_ingest_error`,
  `skipped-no-lab`) without aborting; a non-completed sweep or failed sweep ingestion
  aborts the pipeline (`aborted: true`, CLI exit 1, summary still printed). The pipeline
  never calls `candidate_gate`; gating remains an explicit operator step.
- **CLI**: `vidh agent pipeline <target> --backend-cmd ... [--verify] [--report]`.
- **v1.0.0**: declared stable — all Phase 0–4 acceptance criteria are met and tested
  (safety rails, replay fixtures ×11, pattern library, agent runtime with structured
  ingestion, queue/lock, lab helpers, ledger sync, doctor, CI matrix + release workflow).
  Future work is additive (new fixtures/cards, additional backends, PyPI publishing).

## 2026-12-28 — v1.1.0 (operator experience: dashboard, completion, stub agent, publish CI)

- **`vidh dashboard` [--json]**: read-only workspace overview — targets with card coverage,
  queue status per target, recent agent runs with ingested state, and doctor summary counts
  (ok/warn/fail).
- **Shell completion**: `vidh --install-completion` / `--show-completion` (Typer 0.30
  completion options enabled).
- **`examples/stub-agent.py`**: demo host agent CLI implementing `sweep` + `poc-verifier`
  with canned `json vidh-result` blocks, plus `examples/README.md` walkthrough for trying
  `vidh agent pipeline ... --backend-cmd "python examples/stub-agent.py" --verify` without
  an LLM.
- **`publish.yml`**: manual PyPI publish workflow (trusted publishing, id-token only) on
  `workflow_dispatch`; PyPI name `vidh` confirmed available.
- Tests: `tests/test_dashboard.py` (empty/intake-only/audited workspaces, text+JSON CLI,
  agent-run rows from the pipeline, CLI end-to-end with stub agent) + `tests/test_agent_pipeline.py`
  stub-agent CLI test.
- README/ROADMAP/CHANGELOG updated; version remains 1.0.0 (this adds operator UX on the v1
  stable surface).

