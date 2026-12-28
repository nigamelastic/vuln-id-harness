# Triage a candidate

Every candidate is a `findings/FIND-<slug>-NNN.md` file with YAML frontmatter and the
template's markdown body. Its state lives in frontmatter (`status:`) and is mirrored to
`ledger.sqlite`. Transitions are enforced; prerequisites are checked before anything is
written.

## State machine

```
LEAD ──(hypothesis + named sink)──► TRIAGED
TRIAGED ──(captured PoC output)──► REPRODUCED
REPRODUCED ──(patch file + regression result)──► FIX-TESTED
FIX-TESTED ──(four gates + disciplines validated)──► GATED
GATED ──(all four PASS)──► FINDING
GATED ──(any FAIL)──► DROP / QUEUE
any state ──► NEAR-MISS | DUPLICATE | KNOWN | DROP | QUEUE   (with a recorded reason)
```

Terminal states: `FINDING`, `DROP`, `QUEUE`, `NEAR-MISS`, `DUPLICATE`, `KNOWN`.
Illegal transitions are rejected (`vidh candidate advance` exits 1).

| Command | What it requires / does |
|---|---|
| `vidh candidate advance <t> <id> TRIAGED [--hypothesis ...] [--sink ...]` | Summary + named sink component (`file:line`) |
| `vidh verify run <t> <id>` | Runs `labs/<id>/lab.json` local PoC, captures observed output, moves `TRIAGED -> REPRODUCED` (or refreshes output later) |
| `vidh candidate advance <t> <id> FIX-TESTED --patch P --regression-result "..."` | Patch file must exist (relative to target dir or workspace root) |
| `vidh dup-check <t> <id>` | Records queries/matches/assessment/checked_at into the finding |
| `vidh candidate gate <t> <id> ...` | Records gates + evidence; `REPRODUCED -> (FIX-TESTED) -> GATED -> FINDING/DROP/QUEUE` |
| `vidh candidate advance <t> <id> DROP|QUEUE|NEAR-MISS|DUPLICATE|KNOWN --reason ...` | Records reason |

## What `FINDING` requires (all enforced in code)

- status transitions legal; all four gates `pass` (`--real/--novel/--impact/--quality pass`)
- confidence `High` or `Medium` (Low confidence can only resolve as `DROP`/`QUEUE`)
- captured PoC observed output + `poc_path` ("no PoC, no finding")
- `patch_path` + `regression_result`
- **attacker gain** that passes the impact-only filter (no empty/generic/perf-only text;
  amplified DoS needs explicit unbounded/OOM/memory-corruption terms)
- **Counterevidence** section: strongest case against (not none/N/A), confidence matching
  frontmatter, rationale, severity-change conditions
- **CVSS**: valid v3.0/v3.1/v4.0 vector + per-metric justification + project anchors +
  over/under-scoring checks
- **Novelty** record: queries run, matches found, duplicate/bypass reasoning, timestamp
- **Verifier verdict** (independent verification recorded)
- if `bypass: true`: **Fix verification** (original fix/invariant, PoC re-test on fixed
  code, adjacent bypass attempts, fix depth surface/root-cause, verdict)

`candidate gate` is atomic: if validation fails, the finding file is not modified. Fix the
missing flag/evidence and re-run.

## Common failures and fixes

| Error mentions | Fix |
|---|---|
| `advance to TRIAGED first` | Run `candidate advance ... TRIAGED --hypothesis ... --sink ...` |
| `PoC observed output is missing` | Run `vidh verify run`; the lab command must print output |
| `patch file not found` | Put the patch under `patches/` and pass a valid relative path |
| `Queries run is missing` / novelty | Run `vidh dup-check` (or `--offline --results-file`) first |
| `Strongest case against` / counterevidence | Provide `--counterevidence`, `--confidence`, `--confidence-rationale`, `--severity-change` |
| `performance-only attacker gain rejected` | Name the concrete security gain; for DoS state the amplified availability boundary |
| `Fix verification` | Bypass candidate: supply all five `--fix-*` flags |
| `disposition` | Some gate failed -> add `--disposition drop|queue --reason "..."` |
| `one-root-cause guard` | A finding lists multiple `Code path:` lines in Root cause; file separately or get a human override (`report gen --human-override 'name: reason'`) |
| `status FINDING` on `report gen` | Candidate is not a FINDING yet |

## Dispositions

- `NEAR-MISS` — no deterministic PoC possible; documented, never counted.
- `DUPLICATE` / `KNOWN` — novelty hit; `vidh dup-check ... --duplicate-of GHSA-...` records
  the verdict and transitions automatically.
- `DROP` — gate failed or ruled out (reason required).
- `QUEUE` — below bar / needs more work (reason required).

## After FINDING

1. `vidh report gen <target> <id>` → `report/<id>/REPORT.md` (10 sections) + metadata.
2. `vidh handoff <target>` → `handoff/<id>/` (`REPORT.md`, `POC/`, `PATCH.diff`,
   `CHECKLIST.md`, `SUBMISSION-STEPS.md`, `metadata.json`).
3. A human reviews the checklist, re-runs the PoC, and creates `SIGNED-OFF` themselves.
   The harness never creates it and never submits.
4. Optionally record chains across verified candidates with `vidh chain add` (per-link
   evidence required, end-state scored, reports never merged).
5. `vidh export findings --output FINDINGS.md` for a tracker-compatible summary, and
   `vidh ledger sync --online` if findings carry an `advisory_url`.
