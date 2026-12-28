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
