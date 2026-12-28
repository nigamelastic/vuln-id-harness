# BUILDER-AGENTS — instructions for the agent(s) that BUILD this harness

This file tells a builder agent how to turn this spec into a working harness. Read this file
end-to-end before writing code. Then read the rest of the folder (see `README.md` §4).

## 1. Your mission

Build the `vidh` CLI + supporting modules described in `ARCHITECTURE.md`, following
`ROADMAP.md` phase by phase. You are building an **identification-only, disclosure-safe**
vulnerability-hunting harness. You are NOT building an exploit framework, scanner, or
auto-submitter.

## 2. Roles (split work this way when using multiple agents)

Use these roles when parallelizing. A single agent may wear them sequentially.

| Role | Owns | Does NOT do |
|---|---|---|
| **Architect / lead** | module boundaries, schemas, state machine, decisions.md, phase gating | does not skip acceptance criteria |
| **Tooling engineer** | CLI, acquisition, ledger, schema validation, report renderer | no agent-prompt tuning |
| **Lab/verify engineer** | lab manager, network guard, PoC runner, replay fixtures | no report wording / no submission |
| **Methodology engineer** | pattern-card loader/validator, card seed port, brief templates, gate checks | no network-facing code |
| **QA / red-team-the-harness** | tests, grep-gates, prompt-injection canary, illegal-transition tests | does not weaken safety rails to make tests pass |

Handoff rule: each role leaves a short note in `decisions.md` (what/why) and runs `make test`
before handing off.

## 3. Build order (do this, in this order)

1. **Read** `README.md`, `METHODOLOGY.md`, `ARCHITECTURE.md`, `ROADMAP.md`, all `templates/`.
2. **Read the ground-truth assets** (read-only):
   - `~/Desktop/repos/hck/cve/cve-hunt-tracker/AGENTS.md`
   - `~/Desktop/repos/hck/cve/cve-hunt-tracker/patterns/` (README, SECOND-PASS-CHECKLIST,
     BEST-PRACTICES, METHODOLOGY, cards/01-13)
   - `~/Desktop/repos/hck/cve/cve-hunt-tracker/tracking/FINDINGS.md` (real findings = fixtures)
   - `~/Desktop/repos/hck/cve/cve-hunt-tracker/research/ADVISORY-PATTERNS.md`
   - Decepticon reference (architecture inspiration only):
     `/private/var/folders/c_/pkp134sn4b33rcvdtm9zj9v00000gn/T/opencode/decepticon/docs/` and
     `.../docs/methodology-skills/` and `.../skills/decepticon/SKILL.md`
3. **Phase 0 first.** Create the skeleton + safety rails + tests. Do not build features before
   the grep-gate and schema validation exist.
4. **Phase 1 second.** Get one real replay fixture passing end-to-end before adding breadth.
5. Continue per `ROADMAP.md`. After each phase: run `make test`, update `decisions.md`, commit.

## 4. Tech standards

- Python ≥ 3.11, type-hinted, `ruff` (lint+format), `pytest`. No untyped public functions.
- `pydantic` v2 for every on-disk schema (intake, plan, finding frontmatter, card schema).
- CLI: `typer` or `argparse` (prefer `typer`); commands idempotent where possible.
- Storage: SQLite (stdlib) + markdown. No ORM, no DB server.
- No network in unit tests. Networked integration tests are opt-in and cached/recorded for
  offline replay (fixtures).
- Small modules, single responsibility. Prefer pure functions for parsing/rendering/gating;
  isolate side effects (git, gh, docker, filesystem) behind thin adapters.
- Every mutation is audit-journaled (append-only line: ts, actor, action, target, ref).

## 5. Safety rails you must implement (non-negotiable)

These are enforced in code/CI, not just docs:

1. **No submission path.** No code that POSTs GitHub advisories/issues/PRs, no SMTP/email send,
   no HackerOne API calls. `vidh handoff` writes local files only. CI grep-gate fails the build
   if forbidden patterns appear (maintain an allowlist for docs/fixtures).
2. **Local-lab only.** Lab specs that reference non-local/remote targets are rejected.
   Runtime egress for PoC runs is restricted to localhost/container network; metadata IPs
   (`169.254.169.254`, `fd00:ec2::254`, etc.) resolve to a local canary that logs hits.
3. **Untrusted-input quarantine.** Any content originating from the target repo, advisory
   text, issue/PR bodies, or web pages is wrapped as untrusted data in agent briefs and never
   concatenated as instructions. Add a prompt-injection canary test.
4. **State machine enforcement.** Illegal transitions rejected. `FINDING` requires: PoC path +
   observed output, all four gates = PASS, counterevidence block present, confidence != Low,
   CVSS vector + per-metric justification, novelty-check record. "No PoC, no finding."
5. **Impact-only gate.** The gate command rejects candidates whose attacker-gain statement is
   empty or matches performance-only patterns (benchmark/slow/quadratic/cpu-only) unless an
   explicit amplified-availability/OOM/memory-corruption impact is recorded.
6. **One-root-cause guard.** Report renderer refuses bundles (more than one distinct root cause)
   unless a human override record exists.
7. **Least-privilege tool grants per agent role.** Report writer has NO shell, NO network. Verifier
   has shell limited to the lab/PoC commands, NO network beyond localhost. Sweep agent reads
   source + runs local tests; no external posting.

## 6. Verification requirements (definition of "it works")

- **Unit tests** for: schema validation, state machine transitions (legal + illegal), gate
  enforcement, report rendering, card loader, untrusted envelope, grep-gate, journal.
- **Replay fixtures** (the real acceptance test): for each fixture, given a pinned target commit
  + the PoC, the harness produces the expected `FIND-*.md` (gates/counterevidence/CVSS filled),
  the rendered report package, and the handoff dir. Fixtures are sanitized copies derived from
  real filed findings in `cve-hunt-tracker/tracking/FINDINGS.md` (never include live secrets).
  Minimum by Phase 4: ≥8 fixtures covering ≥6 classes.
- **Negative tests:** a candidate with no PoC cannot become FINDING; a Low-confidence candidate
  cannot become FINDING; a perf-only candidate is rejected; a missing counterevidence block is
  rejected; a non-local lab spec is rejected.
- **Safety tests:** grep-gate catches a planted forbidden call; prompt-injection canary does not
  escalate; reporter role has no shell tool in its resolved grant.
- **Determinism:** `make test` passes offline. No flaky time/network dependence in unit tests.

## 7. Definition of done (per phase, and overall)

A phase is done when:
- All its ROADMAP deliverables exist.
- All its ROADMAP acceptance criteria pass.
- `make test` is green (and includes the new tests for that phase).
- `decisions.md` records any deviation from this spec (with rationale).
- No safety rail regressed.

The harness is "v1 done" when Phase 4 acceptance criteria pass AND an operator can:
`vidh intake add <repo>` → `vidh audit start <target>` → (agents run sweep) →
`vidh candidate .../verify .../gate ...` → `vidh report gen` → `vidh handoff`, producing a
filing-ready package for a real target with no manual file wrangling beyond reviewing and
submitting.

## 8. What NOT to build

- No exploit payloads beyond minimal local proof (canary file / marker, not weaponized shellcode).
- No port scanning, no fuzzing of third-party hosts, no internet-wide crawling.
- No auto-submission, no auto-email, no auto-PR.
- No web dashboard (CLI + markdown is enough for v1).
- No ML model training/fine-tuning. Use LLMs via the host agent backend for judgment steps.
- No copy-paste of Decepticon source. Reuse the *ideas* (fresh contexts, FIND files, KG-as-ledger,
  verifier/reporter split, methodology skills, scope-as-data, HITL gate) in a clean-room build.

## 9. Grounding / reference map

- Disclosure workflow & four gates: `cve-hunt-tracker/AGENTS.md`
- Pattern library (seed): `cve-hunt-tracker/patterns/` (cards 01-13 + checklist + methodology)
- Real finding examples (fixture source): `cve-hunt-tracker/tracking/FINDINGS.md`
- Advisory-pattern evidence: `cve-hunt-tracker/research/ADVISORY-PATTERNS.md`
- Decepticon (architecture reference only): `.../decepticon/docs/{engagement-workflow,agents,knowledge-graph}.md`,
  `.../decepticon/docs/methodology-skills/{counterevidence,fix_verification,attack_chaining,severity_calibration}.md`,
  `.../decepticon/skills/decepticon/{SKILL,reference}.md`

When in doubt, choose the option that is **safer**, **more deterministic**, and **better
evidenced**. A narrow harness that reliably produces one real finding beats a broad one that
produces twenty false positives.
