# vuln-id-harness — Autonomous Vulnerability-Identification Harness for Open-Source Targets

**Status: v0.1.0 implementation.** Phase 0 (foundation + safety rails), Phase 1 (MVP
end-to-end replay pipeline), and Phase 2 (pattern library + candidate disciplines) are
implemented and tested. Phase 3/4 items are partially built as scaffolding; see
[Implementation status](#implementation-status) and `CHANGELOG.md`.

`vidh` takes an open-source target (a GitHub repo with a published security process) and
drives it through a repeatable, evidence-driven pipeline that **identifies real, novel,
high-impact vulnerabilities** and produces filing-ready reports — with a human in the
loop for every external action.

The system is inspired by BitterSecurity's
[Decepticon](https://github.com/BitterSecurity/Decepticon) (an autonomous red-team agent),
but scoped down to **identification only**:

- Decepticon executes attack chains against live, authorized targets (recon → exploit → C2).
- This harness audits **source code + local labs the operator starts**, verifies candidates with
  **disclosure-safe local PoCs**, and stops at the report. No exploitation automation beyond
  what is needed to prove impact locally. No C2, no persistence, no lateral movement, no
  scanning of third-party hosts.

The design reuses what makes Decepticon work — fresh-context specialist agents, durable
findings on disk (`FIND-*.md`), a typed ledger, an independent verifier role,
scope-as-data, and methodology disciplines (counterevidence, fix verification, attack
chaining, severity calibration) — while replacing the offensive kill chain with the
responsible-disclosure pipeline described in [`METHODOLOGY.md`](METHODOLOGY.md).

> **Why `vidh`?** `vuln` (vulnerability) + `id` (**identification**, not exploitation) +
> `harness` (the deterministic agent scaffolding: tool adapters, fresh-context briefs,
> state machine, ledger, local-lab guard, schemas). The working name `vidh` is the CLI.

## Quick start

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --dev
uv run vidh init                      # scaffold workspace: vidh.yaml, ledger.sqlite, patterns/
uv run vidh replay fixtures/jupyterhub-1-next-url-htab   # offline end-to-end demo
```

Typical audit flow:

```bash
# 1. Record target intake (must include the documented private disclosure channel)
uv run vidh intake add owner/repo --channel github-pvr \
  --contact https://github.com/owner/repo/security/advisories/new \
  --ecosystem pypi --audit-commit <sha> --latest-tag v1.2.3

# 2. Acquire artifacts, detect surfaces, select applicable pattern cards
uv run vidh audit start owner/repo            # add --offline to skip clone/network

# 3. Create a candidate (LEAD) and advance it with hypothesis + named sink
uv run vidh candidate new owner/repo --title "..." --class "CWE-918 SSRF" \
  --component src/fetch.py:42 --source card-03 --summary "..." --root-cause "..."
uv run vidh candidate advance owner/repo FIND-repo-001 TRIAGED \
  --hypothesis "..." --sink src/fetch.py:42

# 4. Place a local lab PoC under workspaces/<slug>/labs/<id>/lab.json + poc/, then verify
uv run vidh verify run owner/repo FIND-repo-001      # -> REPRODUCED (+ observed output)

# 5. Novelty / duplicate battery (read-only; --offline requires recorded --results-file)
uv run vidh dup-check owner/repo FIND-repo-001

# 6. Record four gates + counterevidence + CVSS + novelty + verifier (+ fix verification)
uv run vidh candidate gate owner/repo FIND-repo-001 --real pass --novel pass \
  --impact pass --quality pass --attacker-gain "..." --counterevidence "..." \
  --confidence High --confidence-rationale "..." --severity-change "..." \
  --cvss "CVSS:3.1/..." --cvss-justification "..." --cvss-anchors "..." \
  --cvss-checks "..." --verifier-verdict "..." --patch patches/FIND-repo-001.patch \
  --regression-result "..." --disposition finding          # -> FINDING

# 7. Render the report and local human-submission package (never submits)
uv run vidh report gen owner/repo FIND-repo-001
uv run vidh handoff owner/repo
```

A human reviews `handoff/<id>/`, creates `SIGNED-OFF` themselves, and submits via the
project's documented private channel. No network submission code path exists.

## Goal

Build an autonomous agent system that takes an open-source target (a GitHub repo with a
published security process) and drives it through a repeatable, evidence-driven pipeline
that **identifies real, novel, high-impact vulnerabilities** and produces filing-ready
reports — with a human in the loop for every external action.

## Scope

### In scope (the harness does all of this)

1. **Target intake & scoping** — accept a target repo, validate it has a documented private
   disclosure channel, record scope and disclosure policy as machine-readable data.
2. **Code acquisition** — clone/fetch pinned commits (audit commit + latest release tag),
   fetch published advisories, run `git log` on security-relevant history, detect surfaces.
3. **Hypothesis generation** — advisory-pattern analysis, recent-fix bypass mining, surface
   enumeration, per-target hypotheses.
4. **Pattern-library second pass** — run the reusable pattern cards (see
   `templates/PATTERN-CARD-SCHEMA.md`; the 13 seed cards are adapted from
   `cve-hunt-tracker/patterns/cards/`) as a mandatory pass over every target.
5. **Candidate verification** — build/start local lab instances, produce deterministic local
   PoCs (unit/integration tests or exact commands + observed output), verify on the cited
   commit **and** the latest release tag, test a proposed fix + regression test.
6. **Counterevidence & severity gating** — every candidate gets a mandatory counter-case,
   confidence rating, and severity-change conditions before it can advance.
7. **Novelty / duplicate search** — public issues/PRs (open+closed), repo advisories,
   OSV/NVD, local advisory dataset; bypasses of existing CVEs stated explicitly with proof.
8. **Chaining analysis** — link verified candidates whose outputs/privileges compose; score
   chains by verified end-state (never by summing scores).
9. **Report generation** — produce structured, filing-ready reports from templates.
10. **Tracker maintenance** — update findings ledger/status files after every status change.

### Out of scope (hard constraints — enforced by code, not just prose)

- **Local labs only.** The harness only tests systems it or the operator starts locally.
  It never scans, probes, or attacks third-party hosts, staging environments, or production
  deployments. Lab egress runs through a localhost-only guard proxy.
- **Identification only.** No exploitation frameworks, no C2, no post-exploitation, no
  weaponized payloads beyond minimal disclosure-safe proof.
- **No public PoCs or public issues.** PoCs and vulnerability details stay local.
- **Human submits.** The harness has no submit command; `handoff` writes local files only
  and `SIGNED-OFF` must be created by a human.
- **Impact-only bar.** Performance-only findings (benchmark regressions, slow paths,
  bounded quadratic CPU, memory tuning) are never findings. DoS counts only with a real
  availability boundary with strong amplification / memory corruption.
- **One root cause per report.** Bundling unrelated issues is refused by the report
  generator unless a human override is recorded.
- **Honesty.** No speculation, no fabricated PoCs, no claimed impact not observed. A
  candidate without a working deterministic PoC is a "near miss", never a finding.

## Safety architecture (enforced in code/CI)

- **No submission path exists.** No email sender, no advisory/issue/PR POST wrapper.
  `tests/test_init_safety_envelope.py` + `vidh safety check` run a static grep-gate over
  `src/vidh/` in CI and fail on forbidden patterns (`smtplib`, HTTP client `.post(`,
  `gh api -X POST`, issue/PR creation helpers, advisory submission URLs, ...).
- **Local-lab enforcement.** `lab.validate_lab_spec` rejects non-local `allow_hosts`,
  metadata endpoints, non-local URLs in commands/env, and cwd/poc paths escaping the
  workspace. `lab.run_lab` rebuilds a sanitized child environment (no operator secrets,
  `HOME`/`TMPDIR` inside the lab) and routes HTTP(S)/ALL proxy env through an in-process
  blocking localhost proxy that records non-local requests (including
  `169.254.169.254`) as canary hits in the journal/ledger.
- **Untrusted-input quarantine.** Target-derived text is wrapped by
  `envelope.wrap_untrusted` in a random-boundary untrusted-data block with a preamble
  instructing agents to treat it strictly as data; boundary tokens occurring in the
  content are redacted so a closing marker cannot be forged. Canary test included.
- **State machine + gate validation.** Illegal transitions are rejected. `FINDING`
  requires observed PoC output + PoC path, all four gates PASS, confidence High/Medium,
  CVSS vector + per-metric justification + project anchors + over/under-scoring checks,
  counterevidence (strongest case against + confidence + rationale + severity-change
  conditions), novelty record, verifier verdict, and fix verification for bypasses.
- **Impact-only filter.** The gate rejects empty/generic attacker-gain, performance-only
  text, and gains without a named security impact unless an amplified availability
  boundary is recorded.
- **One-root-cause guard.** Report generation refuses findings with multiple `Code path:`
  root causes unless a recorded human override exists.
- **Least-privilege role grants.** `report-writer` has no shell and no network;
  `chain-analyst` no shell/network; `sweep` network none; `poc-verifier` localhost-only.
- **Audit journal.** Every mutation appends a line to the target's `journal.md` and the
  SQLite `events` table (append-only).

## CLI reference

| Command | Purpose |
|---|---|
| `vidh init` | Scaffold workspace (`vidh.yaml`, `ledger.sqlite`, `patterns/`, `workspaces/`); idempotent |
| `vidh intake add\|show <repo>` | Record/show validated target intake + disclosure channel |
| `vidh audit start <target>` | Acquire artifacts, detect surfaces, select cards, write `plan.json` + sweep brief |
| `vidh audit status <target> [--json]` | Ledger view: candidates by state, gates, card coverage, chains |
| `vidh audit card <target> <card> --result PASS\|FAIL\|SKIP ...` | Record a pattern-card outcome (PASS requires candidate id; SKIP requires reason) |
| `vidh audit report <target>` | Render aggregate `AUDIT-REPORT.md` (coverage, card outcomes, negatives, limits) |
| `vidh candidate new\|list\|show` | Create (LEAD) / list / show `FIND-*.md` candidates |
| `vidh candidate advance <target> <id> <state>` | Legal state transition with prerequisite checks (patch file existence, regression result, ...) |
| `vidh candidate gate <target> <id> ...` | Record four gates + counterevidence + CVSS + verifier + fix verification; resolves to FINDING/DROP/QUEUE |
| `vidh verify run <target> <id>` | Run the candidate's local-lab PoC under the network guard; captures observed output |
| `vidh dup-check <target> <id>` | Read-only novelty battery (or `--offline --results-file`); records queries/results |
| `vidh report gen <target> <id>` | Render 10-section report package for a FINDING (one-root-cause guard) |
| `vidh handoff <target> [--id ID]` | Write local human-submission package (never submits; no `SIGNED-OFF` creation) |
| `vidh chain add <target> ...` | Record verified attack chain across GATED/FINDING candidates (end-state scored) |
| `vidh replay <fixture-dir>` | Run an offline replay fixture end-to-end and assert expected verdicts/report/handoff |
| `vidh card list\|validate` | Inspect / validate the pattern-card library |
| `vidh brief render <target> --role ...` | Render fresh-context role brief with tool grants + untrusted-input quarantine |
| `vidh export findings` | Export `FINDINGS.md`-compatible markdown table |
| `vidh ledger sync [--online]` | Read-only ledger/advisory sync |
| `vidh safety check` | Run the static safety grep-gate over `src/vidh/` |
| `vidh --version` | Print version |

## Implementation status

| Roadmap phase | Status | Notes |
|---|---|---|
| Phase 0 — skeleton + safety rails | ✅ Done | `vidh` package, schemas, journal, envelope, grep-gate, CI, tests |
| Phase 1 — MVP replay pipeline | ✅ Done | intake → audit → candidate → verify → dup-check → gate → report → handoff; 2 offline replay fixtures |
| Phase 2 — pattern library + disciplines | ✅ Done | 13 schema-validated seed cards, card outcomes, counterevidence/fix-verification/CVSS/chains enforcement, aggregate audit report |
| Phase 3 — agent orchestration | ◐ Partial | role briefs, least-privilege tool grants, `AgentBackend` protocol + `SubprocessBackend`, untrusted-envelope canary; live multi-role audit loops not automated yet |
| Phase 4 — scale & polish | ◐ Partial | read-only `ledger sync`, `export findings`; multi-target claim/lock queue, docker-compose helpers, two-identity provisioner, ≥8 fixtures deferred |

### Replay fixtures (acceptance tests)

`fixtures/` contains sanitized, self-contained replays derived from real filed findings:

| Fixture | Class | Derived from |
|---|---|---|
| `jupyterhub-1-next-url-htab/` | recent-fix bypass (CWE-601 open redirect via HTAB in `next`) | jupyterhub-1 / GHSA-9fxc-85w6-756f |
| `ragflow-2-scored-switch-ssrf/` | SSRF sibling-sink gap (CWE-918) | ragflow-2 / GHSA-5ppm-68pm-5jvw |

`vidh replay` scaffolds a throwaway workspace and runs the full pipeline offline, then
asserts status, gates, CVSS, report sections, handoff files, and that `SIGNED-OFF` is never
created by the harness. Negative-free: a modified fixture with a failed gate resolves to
`DROP` (covered in tests).

## Folder contents

| Path | What it is |
|---|---|
| `README.md` | This file: goal, scope, quick start, implementation status. |
| `METHODOLOGY.md` | The authoritative vuln-identification methodology the harness automates (four gates, pattern second pass, bypass mining, counterevidence, fix verification, chaining, severity calibration). |
| `ARCHITECTURE.md` | Harness design: components, data flow, safety gates, Decepticon concept mapping. |
| `ROADMAP.md` | Phased build plan (Phase 0 → 4), milestones, acceptance criteria. |
| `BUILDER-AGENTS.md` | Exact instructions and role definitions for the builder agent(s). |
| `decisions.md` | Implementation decisions / deviations from the spec. |
| `CHANGELOG.md` | Version history. |
| `LICENSE`, `NOTICE` | Apache-2.0 license + attribution/inspiration notices. |
| `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` | Open-source contribution and security policies. |
| `src/vidh/` | Python package: CLI, schemas, state machine, gates, lab guard, acquisition, dup-check, report/handoff, replay, cards, briefs/agents, seed cards. |
| `fixtures/` | Offline replay fixtures (sanitized known findings). |
| `templates/` | `FINDING-TEMPLATE.md`, `REPORT-TEMPLATE.md`, `PATTERN-CARD-SCHEMA.md`, `SWEEP-BRIEF.md`, `AUDIT-STATE-SCHEMA.md`. |
| `tests/` | Pytest suite: unit, negative, safety, CLI, and replay tests (158 tests; offline). |

### Workspace layout (created by `vidh init` / commands)

```
<workspace-root>/
  vidh.yaml
  ledger.sqlite
  journal.md
  patterns/cards/*.md          # seed library copied on init; new cards picked up automatically
  workspaces/<target-slug>/
    intake.yaml · plan.json · journal.md · SWEEP-BRIEF.md · AUDIT-REPORT.md
    src/                       # pinned target clone (online acquisition)
    research/                  # advisories.json, fixes.json, dup-check records
    findings/FIND-<slug>-NNN.md
    labs/<id>/poc/ · lab.json · last-run.log
    patches/FIND-<slug>-NNN.patch
    report/FIND-<slug>-NNN/REPORT.md + metadata.json
    handoff/FIND-<slug>-NNN/REPORT.md · POC/ · PATCH.diff · CHECKLIST.md · SUBMISSION-STEPS.md · metadata.json
    briefs/<role>.md
```

## Development

```bash
make test     # pytest, offline, 158 tests
make lint     # ruff + static safety grep-gate
make replay   # replay both fixtures
make fmt      # format/fix
```

CI (`.github/workflows/ci.yml`) runs `uv sync --dev`, `make test`, ruff, and
`vidh safety check` on pushes and pull requests.

## License & attribution

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Pattern-card content
is adapted from the operator's `cve-hunt-tracker` workspace (attribution retained in each
card and fixture); architectural inspiration from BitterSecurity's Decepticon (Apache-2.0,
ideas only — no code copied).
