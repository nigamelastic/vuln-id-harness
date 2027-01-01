# vuln-id-harness (`vidh`)

**An autonomous vulnerability-identification harness for open-source projects.**

`vidh` takes a GitHub repository, helps you hunt for real security bugs with a repeatable,
evidence-driven process, and turns the strongest candidates into filing-ready reports.

It stops at the report. **A human always reviews and submits.**

> Why the name? `vuln` (vulnerability) + `id` (**identification**, not exploitation) +
> `harness` (the scaffolding around the work: briefs, checks, lab runner, ledger).
> The CLI is called `vidh`.

---

## What it actually does

- **Gives you a repeatable hunt process.** Not just "ask an LLM to find bugs": each target
  goes through scoping, surface detection, recent-fix bypass mining, a library of 13
  vulnerability pattern cards, local proof-of-concept verification, and a hard evidence bar.
- **Keeps your work on disk.** Findings, evidence, plans, and journals are plain markdown +
  SQLite in a workspace folder. Nothing important lives only in a chat window.
- **Proves findings before calling them findings.** No working local PoC, no finding. Every
  candidate needs observed output, negative control, four passing gates, counterevidence,
  a novelty record, calibrated CVSS, and an independent verifier verdict.
- **Learns from each exercise.** Card outcomes, near-misses, duplicates, and confirmed
  findings are recorded in the workspace ledger/journal and can be turned into reusable
  learnings (`vidh learn` / `LEARNINGS.md` + global memory). Future briefs and audits can
  reuse those patterns instead of starting from zero.
- **Works across more than one repo.** Targets are queued with atomic claim/lock and get
  isolated workspaces (`vidh audit enqueue/next/queue`), so multiple repos can be audited
  without mixing state.
- **Stays safe and local.** PoCs run only against local labs behind a localhost-only network
  guard. The harness has no code path to submit advisories, post issues, or send email.
- **Works offline.** Eleven demo fixtures replay real filed findings end-to-end without
  touching the network.

---

## Try it in 30 seconds

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
# from source
git clone https://github.com/nigamelastic/vuln-id-harness.git
cd vuln-id-harness
uv sync --dev
uv run vidh init
uv run vidh replay fixtures/jupyterhub-1-next-url-htab
```

Full local smoke (init → stub-agent pipeline → verify → gate → report → handoff):

```bash
make smoke
```

> PyPI package metadata is ready (`uv build` works). Once the `publish` workflow is run by
> the maintainer, you’ll also be able to `uv tool install vidh` / `uvx vidh`.

That last command creates a temporary workspace and runs the whole pipeline on a sanitized
copy of a real filed finding: intake → audit plan → candidate → local PoC under the network
guard → duplicate check → four gates + CVSS + counterevidence → 10-section report →
handoff package. You'll see a JSON summary with `"passed": true` and `"status": "FINDING"`.

Replay all eleven fixtures:

```bash
make replay
```

Check that your environment and workspace are healthy with:

```bash
uv run vidh doctor
```

---

## Architecture & data flow

The interactive Archify diagrams (source JSON + delivered HTML) live in
[`docs/diagrams/`](docs/diagrams/):

- **Architecture:** [`vidh-architecture.html`](docs/diagrams/vidh-architecture.html)
  (source: [`vidh-architecture.architecture.json`](docs/diagrams/vidh-architecture.architecture.json))
- **Data flow / learning loop:** [`vidh-dataflow.html`](docs/diagrams/vidh-dataflow.dataflow.html)
  (source: [`vidh-dataflow.dataflow.json`](docs/diagrams/vidh-dataflow.dataflow.json))

At a high level:

```text
Target repo + scope
   -> vidh CLI (intake/audit/gate/handoff)
      -> research engine (pinned code, advisories, fixes, surfaces)
      -> agent roles (sweep / verify / chain / report) using pattern cards
      -> local lab + localhost-only guard (deterministic PoC)
      -> workspace memory (ledger, findings, journal, learnings)
      -> human handoff package (local only; human submits privately)

Public signals (advisories/OSV/issues) and prior learnings feed the next audit.
```

## Can it find real vulnerabilities?

**Yes, as a harness — with the right inputs.** `vidh` is designed to make real
vulnerability identification repeatable and evidence-based, but it is not a magic "press
button, get CVE" scanner.

What makes real findings possible:

- **Pattern-driven hunting.** It uses the cve-hunt-tracker pattern library (13 cards) and
  recent-fix bypass mining — the same classes that produced real filed findings in the
  tracker (SSRF, IDOR/authz, XSS, path traversal, deserialization, CSRF, secret exposure,
  amplified DoS, parser differentials, open redirect/incomplete fixes).
- **Evidence bar.** A candidate only becomes a finding with a deterministic local PoC,
  observed output, counterevidence, novelty check, calibrated severity, verifier verdict,
  and all four gates passing.
- **Local verification.** PoCs run against local labs you control, with network guard and
  audit journal.
- **Memory across runs.** Findings, card outcomes, and learnings are stored so future audits
  can reuse what worked and avoid known dead ends.

What it cannot do by itself:

- **It does not replace a security engineer or a capable model.** The sweep/verifier/report
  roles need a host coding agent CLI (or a human) to read code, form hypotheses, and write
  PoCs. The bundled `examples/stub-agent.py` is a demo, not a real auditor.
- **It does not prove every class automatically.** Some bugs need complex local environments,
  protocol knowledge, or product-specific setup. If no deterministic PoC is possible, the
  result is `NEAR-MISS`, not a finding.
- **It does not scan the internet or submit reports.** It only works on local labs and
  produces local handoff packages.

In short: give `vidh` a real repo, a working local lab, and a capable agent/human operator,
and it provides the workflow, memory, and safety rails needed to find and document real
vulnerabilities responsibly.

## The workflow

Every audit follows the same path. You can drive it from the CLI, or connect your own agent
CLI for the judgment-heavy parts.

**1. Record the target and its private disclosure channel**

```bash
uv run vidh intake add owner/repo \
  --channel github-pvr \
  --contact https://github.com/owner/repo/security/advisories/new \
  --ecosystem pypi --audit-commit <sha> --latest-tag v1.2.3
```

No documented private channel → the harness refuses the target. It never improvises one.

**2. Start the audit**

```bash
uv run vidh audit start owner/repo
```

This pins the code, pulls published advisories and security-fix history, guesses which
surfaces exist (web sessions, URL fetching, file parsing, OAuth, MCP/agent, ...), and picks
the pattern cards that apply. Card 13 (recent-fix bypass mining) always runs. You get a
`plan.json`, a sweep brief, and a checklist of card outcomes to fill in.

**3. Hunt, then create candidates**

Each candidate is a `FIND-<target>-NNN.md` file that moves through a state machine:

```
LEAD → TRIAGED → REPRODUCED → FIX-TESTED → GATED → FINDING
                                               └────→ DROP / QUEUE
```

```bash
uv run vidh candidate new owner/repo \
  --title "Sibling URL fetch bypasses the SSRF guard" \
  --class "CWE-918 SSRF" --component src/fetch.py:42 --source card-03
```

**4. Prove it locally**

```bash
uv run vidh lab init owner/repo FIND-repo-001   # scaffold labs/<id>/ (+ identities, compose starter)
# write your local PoC, copy lab.example.json -> lab.json
uv run vidh verify run owner/repo FIND-repo-001
```

PoCs run with a clean environment (no operator secrets) and a proxy that blocks anything
that isn't localhost. Observed output is captured verbatim into the finding.

**5. Check novelty, then pass the gate**

```bash
uv run vidh dup-check owner/repo FIND-repo-001
uv run vidh candidate gate owner/repo FIND-repo-001 \
  --real pass --novel pass --impact pass --quality pass \
  --attacker-gain "..." --counterevidence "..." --confidence High \
  --confidence-rationale "..." --severity-change "..." \
  --cvss "CVSS:3.1/..." --cvss-justification "..." --cvss-anchors "..." --cvss-checks "..." \
  --verifier-verdict "..." --patch patches/FIND-repo-001.patch \
  --regression-result "fails unpatched / passes patched" --disposition finding
```

Gate validation is all-or-nothing: if something is missing, nothing is written and the
finding stays where it was. Bypass candidates also need fix-verification details
(`--fix-original`, `--fix-retest`, `--fix-adjacent`, `--fix-depth`, `--fix-verdict`).

**6. Generate the report and hand it to a human**

```bash
uv run vidh report gen owner/repo FIND-repo-001
uv run vidh handoff owner/repo
```

`handoff/FIND-repo-001/` contains the draft report, PoC, patch, checklist, and submission
steps. It deliberately does **not** contain `SIGNED-OFF`: a human creates that themselves
after reviewing, and submits through the project's documented private channel.

Want to run several targets at once? Enqueue them and claim atomically:

```bash
uv run vidh audit enqueue owner/repo-a
uv run vidh audit enqueue owner/repo-b
uv run vidh audit next --worker alice
```

---

## What's inside

### Pattern library

13 reusable vulnerability-class cards live in `patterns/cards/` (copied on `vidh init`,
also bundled in `src/vidh/seed/`). They cover auth/session, authz/IDOR, SSRF, parser
differentials, file/path/archive, deserialization, OAuth/OIDC/JWT, MCP/agent boundaries,
secret exposure, XSS, amplified DoS, race conditions, and recent-fix bypass mining.

Add your own card with `templates/PATTERN-CARD-SCHEMA.md` — it's picked up on the next
audit. (`docs/add-a-pattern-card.md` walks through it.)

### Replay fixtures

Offline, sanitized replays of real filed findings. Eleven fixtures covering ten primary
CWE classes plus a parser-differential case:

| Fixture | Class | Filed as |
|---|---|---|
| `jupyterhub-1-next-url-htab` | Open redirect bypass (CWE-601) | GHSA-9fxc-85w6-756f |
| `ragflow-2-scored-switch-ssrf` | SSRF sibling-sink gap (CWE-918) | GHSA-5ppm-68pm-5jvw |
| `authentik-1-proxy-header-spoofing` | Header/identity spoofing (CWE-345) | GHSA-85w3-whqc-8x95 |
| `comfyui-1-dataset-prefix-traversal` | Path traversal bypass (CWE-22) | GHSA-fv5w-wpwg-gfw5 |
| `label-studio-1-task-password-disclosure` | Stored credential read-back (CWE-200/522) | GHSA-64rx-jqvf-c955 |
| `sglang-2-magi2-pickle-rce` | Checkpoint pickle RCE (CWE-502) | GHSA-4h34-5pgw-wqp4 |
| `khoj-2-magic-link-login-csrf` | Login CSRF (CWE-352) | GHSA-qrxf-5rc8-pmwh |
| `invokeai-1-private-style-preset-idor` | Cross-user IDOR (CWE-639/863) | GHSA-qqgq-3rm6-vf82 |
| `label-studio-3-asyncpage-upload-xss` | Stored XSS via sandbox-ignoring page swap (CWE-79) | GHSA-8gp2-rp6f-gcp5 |
| `pypdf-1-xform-budget-amplification` | Amplified DoS via budget multiplication (CWE-400/407) | GHSA-f8v9-9gm3-ffp2 |
| `ragflow-1-exesql-dsn-injection` | Parser-differential DSN injection SSRF (CWE-918/88) | GHSA-8jjx-7959-p6jq |

More in [`fixtures/README.md`](fixtures/README.md); how to add one in
[`docs/add-a-replay-fixture.md`](docs/add-a-replay-fixture.md).

### Workspace layout

```
vidh.yaml · ledger.sqlite · journal.md · patterns/cards/
workspaces/<target-slug>/
  intake.yaml · plan.json · journal.md · SWEEP-BRIEF.md · AUDIT-REPORT.md
  src/                     pinned clone (online acquisition)
  research/                advisories, fixes, dup-check records
  findings/FIND-*.md       candidates (frontmatter + template sections)
  labs/<id>/               lab.json, poc/, identities.json, last-run.log
  patches/ · report/ · handoff/ · briefs/ · agent_runs/
```

---

## Safety, by design

These aren't guidelines — they're enforced in code and CI:

- **No submission path exists.** No email sender, no advisory/issue/PR POST wrapper. A
  static grep-gate (`vidh safety check`) fails CI if forbidden patterns appear in the source.
  `handoff` writes local files only, and `SIGNED-OFF` is human-created.
- **Local labs only.** Lab specs with non-local hosts, cloud metadata endpoints, or paths
  outside the workspace are rejected. PoC subprocesses get a sanitized environment (no
  operator secrets) and run behind a blocking localhost-only proxy that logs any non-local
  request as a canary hit.
- **Untrusted content stays data.** Repo files, advisories, and web text are wrapped in
  randomized untrusted-data envelopes in agent briefs so they can't smuggle instructions.
- **Hard evidence bar.** `FINDING` requires observed PoC output, four passing gates,
  High/Medium confidence, justified CVSS with project anchors, counterevidence, a novelty
  record, a verifier verdict, and fix verification for bypasses.
- **No junk findings.** Empty or performance-only attacker gains are rejected (amplified
  DoS needs an explicit availability boundary), and reports with multiple root causes are
  refused unless a human records an override.
- **Least privilege for agents.** `report-writer` and `chain-analyst` have no shell or
  network; `sweep` has no network; `poc-verifier` is localhost-only.

---

## Command cheat sheet

| Command | What it does |
|---|---|
| `vidh init` | Create the workspace (`vidh.yaml`, `ledger.sqlite`, `patterns/`) — safe to re-run |
| `vidh intake add\|show <repo>` | Validate and record a target + its disclosure channel |
| `vidh audit start <target>` | Acquire artifacts, pick applicable cards, write plan + brief |
| `vidh audit enqueue\|next\|queue` | Multi-target queue with atomic claims (`--release`/`--complete`) |
| `vidh audit status <target> [--json]` | Candidates by state, gates, card coverage, chains |
| `vidh audit card <target> <card> --result ...` | Record one pattern-card outcome (no silent skips) |
| `vidh audit report <target>` | Write the aggregate `AUDIT-REPORT.md` |
| `vidh candidate new\|list\|show\|advance` | Create and move candidates through the state machine |
| `vidh candidate gate <target> <id> ...` | Record gates + evidence; resolve to FINDING/DROP/QUEUE |
| `vidh lab init <target> <id> [--compose]` | Scaffold `labs/<id>/` with identities + compose starter |
| `vidh verify run <target> <id>` | Run the local PoC under the network guard; capture output |
| `vidh dup-check <target> <id>` | Read-only novelty battery (or `--offline --results-file`) |
| `vidh report gen <target> <id>` | Render the 10-section report for a FINDING |
| `vidh handoff <target>` | Write the local human-submission package (never submits) |
| `vidh chain add <target> ...` | Record a verified chain (per-link evidence, end-state scored) |
| `vidh brief render <target> --role ... [--finding ID]` | Render a fresh-context role brief (methodology excerpts + quarantine) |
| `vidh agent run\|pipeline\|ingest\|check-result\|runs\|grants` | Run role tasks or the full pipeline; ingest results (run or `--file`); validate a result file; inspect runs/grants |
| `vidh card list\|validate` | Inspect or validate the pattern library |
| `vidh replay <fixture-dir>` | Run a replay fixture end-to-end offline |
| `vidh ledger sync [--online]` | Read-only refresh of external advisory state for findings |
| `vidh export findings` | `FINDINGS.md`-style markdown table |
| `vidh safety check` | Static safety grep-gate over the source |
| `vidh dashboard [--json]` | Read-only workspace overview: targets, card coverage, queue, recent runs, doctor |
| `vidh doctor` | Environment + workspace health check (git/gh, safety gate, ledger, cards, findings) |
| `vidh learn add\|list` | Record/list learnings from exercises (fed into future agent briefs) |

Step-by-step guides: [`docs/run-an-audit.md`](docs/run-an-audit.md) ·
[`docs/agent-orchestration.md`](docs/agent-orchestration.md) ·
[`docs/triage-a-candidate.md`](docs/triage-a-candidate.md) ·
[`docs/add-a-pattern-card.md`](docs/add-a-pattern-card.md) ·
[`docs/add-a-replay-fixture.md`](docs/add-a-replay-fixture.md).

---

## Using your own agent CLI

`vidh` is agent-agnostic. Render a brief, or let it run your host coding-agent CLI with the
brief on stdin:

```bash
uv run vidh agent run owner/repo --role sweep \
  --backend-cmd "<your-agent-cli> --non-interactive" \
  --task-ref sweep-1 --timeout 900 --ingest

# or chain sweep -> local verify -> verifier (-> report) in one command:
uv run vidh agent pipeline owner/repo \
  --backend-cmd "<your-agent-cli> --non-interactive" --timeout 900 --verify
```

Each run gets a fresh brief (tool grant, cards, the role's methodology excerpts, hard
constraints, quarantined excerpts, and a **structured result contract**), a wall-clock
budget, a ledger record, and an artifact under `agent_runs/`. Hung runs are killed and
marked stale.

When the agent finishes with a fenced `json vidh-result` block, `--ingest` (or
`vidh agent ingest <target> <run-id>`) validates it strictly and applies it through the same
audited functions the CLI uses — creating hypotheses/candidates/card outcomes, recording a
verifier verdict, adding verified chains, or generating reports. Nothing bypasses the state
machine or gates; invalid results are rejected without changing the workspace.

```bash
# verifier brief includes the candidate finding (quarantined) + lab paths
uv run vidh agent run owner/repo --role poc-verifier --finding FIND-repo-001 \
  --backend-cmd "<your-agent-cli> --non-interactive" --ingest
```

You can also skip the runner and feed `briefs/<role>.md` to a human or agent manually —
everything still works. Details and JSON schemas: `docs/agent-orchestration.md`.

---

## Project status

**v1.0.0** — all roadmap phases complete. An operator can go from
`vidh intake add` → `vidh audit start` → agent sweep (or `vidh agent pipeline`) →
`vidh verify run` / `vidh candidate gate` → `vidh report gen` → `vidh handoff` and produce
a filing-ready package, with the only manual steps being PoC authoring and the final
human review/submission.

| Area | Status |
|---|---|
| Phase 0 — skeleton + safety rails | ✅ Done |
| Phase 1 — end-to-end replay pipeline | ✅ Done |
| Phase 2 — pattern library + candidate disciplines | ✅ Done |
| Phase 3 — agent orchestration | ✅ Briefs with methodology + structured result contracts, budgets, run ledger, tool allowlists, validated result ingestion; bring your own agent CLI |
| Phase 4 — scale & operator workflow | ✅ Queue/lock, lab helpers, ledger sync, export, 11 fixtures, `doctor`, `dashboard`, completion, docs |

Tested with `pytest` (offline), `ruff`, and a safety grep-gate; CI runs all three on Python
3.11, 3.12 and 3.13, and `v*` tags publish wheels + sdist via GitHub Releases.

### Want the details?

- [`METHODOLOGY.md`](METHODOLOGY.md) — the hunting method: four gates, pattern second pass,
  bypass mining, counterevidence, fix verification, chaining, severity calibration.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — components, data model, safety architecture.
- [`ROADMAP.md`](ROADMAP.md) — phased plan with acceptance criteria and status.
- [`CHANGELOG.md`](CHANGELOG.md) · [`decisions.md`](decisions.md) — what changed and why.
- [`docs/agent-orchestration.md`](docs/agent-orchestration.md) — agent runner, tool grants,
  structured `json vidh-result` contracts, and ingestion rules.
- [`templates/`](templates/) — finding, report, pattern-card, sweep-brief, and state schemas.

---

## Contributing

Contributions welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). The non-negotiable rule: keep the safety
invariants intact (local labs only, no submission path, no public PoC leaks, no PoC = no
finding). Report security issues in `vidh` privately per [`SECURITY.md`](SECURITY.md).

```bash
make test    # pytest, offline
make lint    # ruff + safety grep-gate
make replay  # all replay fixtures
make fmt     # format/fix
```

## License

[Apache-2.0](LICENSE) — see [`NOTICE`](NOTICE) for attribution. Pattern cards and fixture
metadata are adapted from the `cve-hunt-tracker` workspace; the design is inspired by
BitterSecurity's [Decepticon](https://github.com/BitterSecurity/Decepticon) (ideas only,
no code copied).
