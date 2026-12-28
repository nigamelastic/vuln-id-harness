# ARCHITECTURE — the vuln-id-harness design

This document specifies what the builder builds. Design principles first, then components,
data model, workspace layout, safety architecture, and the explicit mapping from Decepticon
concepts onto our disclosure-safe workflow.

## 0. Design principles

1. **Agent-in-the-loop, scripts-at-the-boundaries.** The harness is a hybrid: deterministic
   Python tooling for everything mechanical (clone, fetch advisories, run tests, diff, render
   templates, update ledgers, validate schemas) and **agent briefs** (markdown prompts with
   tool access) for everything judgmental (hypotheses, PoC authoring, counterevidence,
   verification). Never ask an LLM to do something a script can do deterministically; never
   ask a script to do something requiring judgment.
2. **Durable state on disk, fresh contexts per task.** Every piece of knowledge lives in
   files (findings, ledger, journals), never in an agent's context window. Every spawned agent
   gets a fresh context + exactly the brief and files it needs (Decepticon's fresh-context
   model). An agent that crashes loses nothing.
3. **State machine enforced by the tooling.** Candidate states (`METHODOLOGY.md` §3) are
   fields in the ledger; the CLI refuses illegal transitions (e.g., marking FINDING without a
   PoC path and gate verdicts) and validates every finding file against its template schema.
4. **Safety gates are code, not prose.** The disclosure-safe constraints (local-only, no
   public posting, human submits) are implemented as enforced guards (network policy, missing
   submit commands, approval files), not just instructions. See §5.
5. **Small and boring.** No database server, no web UI in MVP. SQLite/JSON + markdown files +
   a CLI. Add services only when a phase's acceptance criteria demand it.

## 1. Component overview

```
                        ┌─────────────────────────────────────────────┐
                        │                vidh CLI (Python)            │
                        │  intake · audit · verify · gate · report    │
                        └──────┬──────────────────────────┬───────────┘
                               │                          │
        ┌──────────────────────┼──────────────────────────┼─────────────────────┐
        ▼                      ▼                          ▼                     ▼
 ┌─────────────┐      ┌────────────────┐         ┌──────────────┐      ┌─────────────┐
 │ Acquisition │      │ Agent runner   │         │ Lab manager  │      │ Ledger      │
 │ (git, gh,   │      │ (brief render, │         │ (docker/     │      │ (findings.  │
 │  OSV,       │      │  subagent      │         │  compose,    │      │  json+md,   │
 │  advisory   │      │  spawn, fresh  │         │  fixtures,   │      │  state      │
 │  dataset)   │      │  contexts)     │         │  net guard)  │      │  machine)   │
 └─────────────┘      └────────────────┘         └──────────────┘      └─────────────┘
        │                      │                          │                     │
        ▼                      ▼                          ▼                     ▼
 ┌────────────────────────────────────────────────────────────────────────────────────┐
 │                          Audit workspace (per target, on disk)                      │
 │  intake.yaml · plan.json · hypotheses · FIND-*.md · labs/ · patches/ · report/      │
 └────────────────────────────────────────────────────────────────────────────────────┘
```

### 1.1 CLI (`vidh`)

Subcommands (MVP set in Phase 1; later phases add the rest):

| Command | Purpose |
|---|---|
| `vidh init` | Scaffold config, ledger DB, pattern library path, workspace root. |
| `vidh intake add <repo-url>` | Interactive target intake → validates disclosure channel, writes `intake.yaml`. |
| `vidh audit start <target>` | Code acquisition + research artifacts + renders the sweep brief (`templates/SWEEP-BRIEF.md`). |
| `vidh audit status <target>` | Ledger view: candidates by state, gates, chains. |
| `vidh candidate new <target>` | Create a `FIND-*.md` from the template (LEAD). |
| `vidh candidate gate <target> <id>` | Interactive four-gate + counterevidence + calibration recording; validates fields. |
| `vidh verify run <target> <id>` | Run a candidate's PoC suite in the lab manager; capture observed output into the finding. |
| `vidh dup-check <target> <id>` | Run the novelty-search script battery; record queries + results. |
| `vidh report gen <target> <id>` | Render the report package from the finding + template. |
| `vidh handoff <target>` | Produce the human submission package directory (never submits). |
| `vidh ledger sync` | Reconcile ledger with external advisory state (read-only API checks). |
| `vidh replay <fixture>` | Run the built-in regression fixtures (known filed findings) end-to-end. |

All commands are scriptable and idempotent where possible; every mutation writes an audit-log
line (who/what/when) into the workspace journal.

### 1.2 Acquisition module

- `git clone --filter=blob:none` (full history for `git log` mining; blobs on demand), pin
  audit commit + latest release tag as refs in the workspace.
- Advisory fetch: `gh api repos/<r>/security-advisories` (paginated) → normalized JSON in the
  local dataset; OSV query per package; NVD optional.
- Security-history extraction: `git log --grep` over security keywords + merge of advisory-fix
  commits → `fixes.json` (commit, advisory, files touched) feeding recent-fix bypass mining.
- All network access is read-only public APIs (github, osv). **No target-system network
  access happens in this module — ever.**

### 1.3 Agent runner

- Renders briefs from templates with workspace paths, target context, applicable pattern
  cards, and methodology excerpts injected.
- Spawns agents as sub-sessions (harness-agnostic adapter: OpenCode `subagent`, Claude Code,
  or plain CLI invocation — define one `AgentBackend` interface, ship one adapter in MVP).
- Enforces: fresh context per task, read-only tool grant for verifier/reporter roles
  (reporter has **no** shell/network tools — mirroring Decepticon's `finding_reporter`),
  untrusted-output quarantine for anything read from the target repo or fetched pages
  (prompt-injection defense: target code and web content are attacker-influenceable input to
  our agents; wrap in an untrusted envelope and never let it re-author instructions).
- Retries/fallback across models per the workspace's observed backend-failure lessons.

### 1.4 Lab manager

- Per-target `lab/` spec: how to build/run the target locally (compose file, dev server, test
  harness). The harness prefers the project's own test fixtures and in-process request
  factories over deployed services.
- Starts/stops local instances; provisions two+ identities/tenants for authz hypotheses.
- **Network guard:** lab processes run with egress restricted to localhost + the local
  container network; a DNS/hosts shim maps any "internal" test hostnames to local containers;
  cloud-metadata endpoints (169.254.169.254 etc.) are blackholed to a local canary server that
  logs hits (proves SSRF-to-metadata without touching real metadata).
- Captures PoC run output verbatim into the finding file (`Observed` blocks).

### 1.5 Ledger

- SQLite database (source of truth for state/gates/queries) + markdown finding files
  (`FIND-*.md`, source of truth for human-readable evidence). Every ledger row references its
  finding file path and vice versa (id in frontmatter).
- Tracks: target, commit/tag pins, candidates, states, gate verdicts, confidence, CVSS,
  CWE, chain links, novelty-search records, report-package paths, external advisory state
  (populated by `ledger sync`, read-only).
- Exports: `FINDINGS.md`-compatible table for the operator's tracker (the harness output must
  be paste-able into cve-hunt-tracker-style tracking files).

### 1.6 Pattern-library runner

- Loads cards matching `templates/PATTERN-CARD-SCHEMA.md`; validates every card on load
  (required sections: applies-to, impact filter, look-fors, variants, local verification,
  drop conditions, prior-art links).
- Per audit: computes applicable cards from target profile (ecosystem, surfaces detected by
  the acquisition module: URL params, file handling, OAuth, MCP, etc.), renders per-card hunt
  briefs, collects per-card outcome records into the audit report.
- Seed library: copy of `cve-hunt-tracker/patterns/cards/01–13` (adapted paths), plus the
  schema so new cards can be added as the hunt progresses.

### 1.7 Report & handoff module

- Renders `templates/REPORT-TEMPLATE.md` with finding evidence, PoC, patch, test results,
  duplicate-check record, calibration record, channel + policy checklist from `intake.yaml`.
- `handoff` produces a directory the human works from: draft report, PoC, patch, regression
  test, submission steps for the exact channel, and a sign-off checkbox file. **No code path
  in the harness can call a submission API or send email** (see §5).

## 2. Data model (key entities)

Full schemas in `templates/AUDIT-STATE-SCHEMA.md`. Summary:

- **Target** — repo url, intake policy record, pins (audit commit, latest tag), status.
- **Audit** — one per target per cycle; plan (hypotheses), card-outcome table, journal.
- **Finding (candidate)** — id, target, state, class/CWE, root cause `file:line`, PoC paths +
  observed output, fix patch + regression results, counterevidence block, confidence, CVSS +
  per-metric justification, chain links, novelty record, gate verdicts, report path.
- **Chain** — ordered finding ids, per-link verification evidence, entry point, end state,
  complexity, combined severity (end-state scored).
- **CardOutcome** — audit id, card id, surfaces, variants, result, candidate ref.
- **FixRecord** — target, advisory/commit, intended invariant, siblings audited, outcome.

## 3. Audit workspace layout (per target)

```
workspaces/<target-slug>/
  intake.yaml               # scope + disclosure policy (validated schema)
  plan.json                 # hypotheses, applicable cards, status
  journal.md                # append-only audit log
  src/                      # pinned clones (audit commit + tag refs)
  research/
    advisories.json         # fetched published advisories
    fixes.json              # security-fix commit inventory
    patterns-notes.md       # dataset-derived notes for this target
  findings/
    FIND-<slug>-001.md      # one per candidate (template-enforced)
    ...
  labs/                     # lab specs + compose files + fixtures
  patches/                  # proposed fixes + TEST_RESULTS.md
  report/
    FIND-<slug>-001/        # rendered report package per finding
  handoff/                  # human submission packages (created on demand)
  AUDIT-REPORT.md           # final aggregate: coverage, card outcomes, negatives, limits
ledger.sqlite               # global (workspace root), not per target
```

## 4. Decepticon concept mapping

| Decepticon concept | Its role there | Our disclosure-safe equivalent |
|---|---|---|
| **Engagement** (operator-approved scope + RoE, `plan/roe.json`) | Authorization boundary for attacks against live targets. | **Audit** + `intake.yaml`: a target, its public repo scope, and its documented private-disclosure channel/policy. Scope data is still machine-enforced (the harness refuses targets without a validated channel; PoC work is confined to the cloned repo + local lab). |
| **OPPLAN** (orchestrator-owned objective DAG) | Execution task lifecycle. | **`plan.json`**: hypothesis/objective list with dependencies (e.g., "verify chain link 2 needs lab from objective 1"), owned by the CLI, updated by agents through ledger commands only. |
| **Specialist agents, fresh context per objective** | 16 kill-chain specialists. | **Role agents, fresh context per task**: sweep agent (per target), card-hunt agent (per card batch), PoC agent (per candidate), verifier agent (per candidate, independent), chain analyst, report writer. Far fewer roles because scope is identification-only. |
| **`findings/FIND-*.md` + independent `finding_verifier`** | Durable findings; independent adjudication via reproduction + negative controls. | Identical: `findings/FIND-*.md` (our template) + a **verifier agent** that re-runs the PoC from fresh context, runs the control (safe-path request must stay safe), and writes an independent verdict into the finding. Candidates the verifier cannot reproduce do not advance. |
| **`finding_reporter`** (no shell tool) | Canonical report writing after verification. | **Report writer role with no shell/network tools** — renders the report only from finding files + templates. |
| **Knowledge graph** (Neo4j, typed nodes/edges, `plan_attack_chains`) | Cross-engagement attack-path modeling. | **Ledger + chain records** (SQLite + markdown). Typed links: finding→root-cause-code, finding→card, finding→fix-commit, finding→chain-link. No graph DB in MVP; the chain analyst queries the ledger. A graph is an optional later phase only if chain analysis outgrows SQLite. |
| **Blue cell / AutoBot** (defensive sensor investigating attacks) | Attack→defend→verify loop. | **Verifier + counterevidence roles** are our "blue": they attack the candidate's claim (counter-case, negative controls, adjacent-bypass testing of our own proposed fix per `METHODOLOGY.md` §11a). No live sensors, no C2. |
| **Sandbox isolation** (Kali container on dedicated network) | Contain offensive tooling. | **Lab manager network guard** (§1.4): local-only egress, blackholed metadata endpoints with local canaries, untrusted-output quarantine for target-derived content. Containment purpose is identical; payload is different (PoC tests, not exploits). |
| **Vulnresearch pipeline** (scanner → detector → verifier → patcher → exploiter; state via KG) | Five-stage vuln research. | Our pipeline is the same shape minus the exploiter: **acquire/research → hypothesize (detector) → PoC-verify → patch (+regression) → gate → report**. State passes through the ledger, exactly like their KG-passed stage state. |
| **TimeWindowMiddleware / HITL approval** | Pause outside authorized windows; operator approval for high-impact actions. | **Approval files + missing-command design**: submission requires a human-created `handoff/<id>/SIGNED-OFF` file; the harness has no submit command at all. Budget caps per audit (token/time) enforced by the runner. |
| **Skills system** (`SKILL.md` + on-demand loading) | Role-conditioned operator guides. | Brief templates + methodology excerpts injected per role; pattern cards loaded on demand per hunt (never all 13 into every context). |

## 5. Safety architecture (enforced, not just documented)

1. **No submission path exists.** The codebase contains no HTTP client for advisory-filing
   APIs, no email sender, no `gh issue create`/PR-open wrappers. `handoff` only writes local
   files. A lint/test in CI fails the build if a forbidden API call pattern appears
   (grep-gate: `security/advisories` POST, `issues` POST, SMTP, etc.).
2. **Local-only lab enforcement.** Lab manager refuses to start a lab whose compose/spec
   references non-local hosts; runtime network policy restricts egress; metadata-IP blackhole
   with local canary.
3. **Untrusted-input quarantine.** Everything read from target repos, fetched advisories, or
   the web is wrapped in an untrusted envelope in agent prompts and never treated as
   instructions (Decepticon's `UntrustedOutputMiddleware` / prompt-injection-shield idea).
4. **Ledger validation.** Schema-validated finding files; illegal state transitions rejected;
   FINDING state requires non-empty PoC observed-output, four gate verdicts, counterevidence
   block, and CVSS justification.
5. **One-root-cause check.** The report generator refuses to render a package whose finding
   file lists more than one distinct root cause without an explicit human override record.
6. **Impact-only filter at intake of candidates.** The candidate template requires an
   "attacker gain" statement; empty/generic gain text (perf, "best practice") is rejected by
   the gate command.
7. **Audit journal.** Every harness action is journaled (append-only), so a human can review
   exactly what the system did and when.

## 6. Tech choices (defaults; builder may deviate with rationale in `decisions.md`)

- **Language:** Python ≥3.11 (matches the operator workspace; `uv` for deps; `pytest` for the
  harness's own tests; `pydantic` v2 for schema validation of intake/plan/finding frontmatter).
- **Storage:** SQLite (stdlib `sqlite3` + a thin DAO) + markdown files. No ORM.
- **CLI:** `typer` (or `argparse` if the builder prefers zero-dep); rich output optional.
- **Agent backends:** one `AgentBackend` interface; MVP adapter = spawn the host coding agent
  CLI non-interactively (OpenCode/Claude Code/Codex); briefs are plain markdown so any
  human/agent can execute them manually (the harness must be usable degraded, agent-free).
- **Lab:** Docker Compose where the target needs services; otherwise native dev-server or
  in-process test harnesses preferred (faster, more deterministic, fewer moving parts).
- **Testing:** the harness ships with unit tests for every CLI command + the replay fixtures
  (§ BUILDER-AGENTS.md). CI-able: `make test` runs green with no network.

## 7. Non-goals (restate, for the builder)

No web UI. No database server. No multi-tenant service. No exploitation/pentest automation.
No C2/persistence/lateral movement. No scanning of anything that is not a local lab. No
autonomous submission. No copying Decepticon code (architecture inspiration only; Decepticon
is Apache-2.0 — if any snippet is ever reused, attribute and license-comply, but the design
intent is a clean-room build).
