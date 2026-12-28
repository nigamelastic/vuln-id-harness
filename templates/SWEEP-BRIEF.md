# Sweep brief (per target) — template

> Rendered by `vidh audit start`. An agent receives this brief + read access to the target clone.

## Target
- Repo: <owner/name> (<url>)
- Audit commit: <sha> (date)
- Latest release/tag checked: <tag> (sha/date)
- Disclosure channel (from intake.yaml): <GitHub PVR / email / VDP> — **human submits**
- Scope notes / policy constraints: <CVSS version, AI disclosure, etc.>

## Inputs to read first (in order)
1. `intake.yaml` and `plan.json` for this target.
2. `research/advisories.json` + `research/fixes.json` (recent fixes to mine).
3. Pattern library: `patterns/README.md` → `patterns/SECOND-PASS-CHECKLIST.md` →
   `patterns/METHODOLOGY.md` → applicable cards in `patterns/cards/`.
4. Tracker/ledger context: prior findings for this target (do not re-litigate ruled-out items
   unless the code changed since).

## Mission
Identify **real, novel, security-impactful** vulnerabilities in this target. Produce candidates
with deterministic local PoCs. Do NOT report performance-only issues.

## Required method (in order)
1. **Recent-fix bypass mining (card 13, first):** for each recent security fix, state the intended
   invariant, then hunt sibling/alternate code paths for the same mistake.
2. **Target-specific hypotheses:** auth/authz/IDOR, SSRF/URL fetchers, file/path/archive,
   deserialization/sandbox, secrets exposure, OAuth/CSRF/state, parser differentials, XSS, and
   strongly-amplified DoS only (per surface).
3. **Pattern-library second pass:** run every applicable card (see plan.json). Record per-card
   outcome: surfaces, variants tried, result PASS/FAIL/SKIP(reason), candidate id.
4. **Candidate pipeline (per candidate, mandatory):** counterevidence (strongest case against +
   confidence High/Med/Low + severity-change conditions) → novelty/duplicate check → fix-
   verification if bypass/patch → attack-chaining evaluation → severity calibration against
   project advisories → four gates (REAL/NOVEL/IMPACT/QUALITY). No PoC = no finding.

## Hard constraints
- Local labs only; never touch third-party hosts.
- No public PoCs/issues/PRs; no maintainer contact.
- Impact-only bar: no perf/CPU-only/bounded-quadratic findings.
- One root cause per report.
- Confidence Low => QUEUE/DROP, never file.

## Deliverables (write to workspace)
- Update `plan.json` (hypotheses + card outcomes).
- One `findings/FIND-<slug>-NNN.md` per candidate (from template).
- `AUDIT-REPORT.md`: scope/commit, method, card-outcome table, candidates with gate verdicts,
  negative results / ruled-out items (with reasons), untested areas, limitations.
- Append actions to `journal.md`.

## Stop conditions
- A candidate fails a gate -> DROP/QUEUE with reason recorded (never "maybe").
- A ruled-out prior item unchanged -> SKIP (cite prior record).
- No qualifying finding -> report "nothing clears the bar" with evidence of what was checked.
