---
id: FIND-<target>-<NNN>
target: <owner/name>
status: LEAD | TRIAGED | REPRODUCED | FIX-TESTED | GATED | FINDING | DROP | QUEUE | NEAR-MISS | DUPLICATE | KNOWN
class: "<e.g. CWE-918 SSRF>"
component: "<file:line / route / function>"
audit_commit: "<sha>"
latest_release_checked: "<tag @ sha>"
source: "<hypothesis | card-XX | fix-mining @ commit>"
confidence: null            # High | Medium | Low (required for FINDING: High/Medium)
cvss: null                 # CVSS:3.1/... or CVSS:4.0/... vector
gates:
  real: null               # null | pass | fail
  novel: null
  impact: null
  quality: null
poc_path: null
patch_path: null
regression_result: null
verifier_verdict: null
attacker_gain: null
novelty_checked_at: null
bypass: false
human_override: null
created_at: null
updated_at: null
---

# FIND-<target>-<NNN> — <short title>

## Summary
One paragraph. What is wrong, where, who can trigger it, and the concrete attacker gain.

## Preconditions / threat model
- Attacker position: <unauth / low-priv / admin / local-user>
- Required config: <default / non-default (name it)>
- Reachability: <remote / local-only / requires user action>

## Reproduction (deterministic)
Steps / commands / test code (local lab only):
1. ...
2. Exit code: ...

### Observed (vulnerable)
```
<exact output>
```

### Expected (safe)
```
<exact output>
```

## Root cause
- Code path: <file:line -> file:line>
- Why the control fails: <parser mismatch / missing check / wrong layer / fallback / etc.>

## Fix verification (if bypass or patch proposed) — METHODOLOGY §2
- Original finding/fix: <advisory/commit/PR + intended invariant>
- PoC re-test on fixed code: <pass/fail>
- Adjacent bypass attempts: <encoding/case/alt entry point/allow-deny boundary + results>
- Fix depth: <surface | root-cause>
- Our patch: <path or N/A>
- Regression test: <fails unpatched / passes patched / legit behavior intact>
- Verdict: <incomplete-fix confirmed | fix complete | patch verified>

## Counterevidence — METHODOLOGY §1 (mandatory)
- Strongest case against: <strongest case against the finding or its severity>
- Confidence: <High | Medium | Low>
- Confidence rationale: <why>
- Severity-change conditions: <what would raise/lower severity>

## Novelty / duplicate check — METHODOLOGY § gate
- Queries run: <issues/PRs, advisories, OSV/NVD, local dataset>
- Matches found: <none | links>
- Why not a duplicate / or why it is a bypass: <...>
- Checked at: <timestamp>

## Attack chain — METHODOLOGY §3
- Chain: <none (single-step) | steps with per-link verification>
- End-state impact: <...> (scored by end state; no CVSS sum)

## Severity / CVSS — METHODOLOGY §4
- CVSS v3.1 (or v4.0 if project requires): <vector>
- Per-metric justification: <AV/AC/PR/UI/S/C/I/A>
- Project anchor(s): <comparable advisory + score + delta>
- Over/under-scoring checks: <notes>

## Four gates (AGENTS.md §1)
- REAL: PASS/FAIL — <evidence>
- NOVEL: PASS/FAIL — <evidence>
- IMPACT: PASS/FAIL — <evidence>
- QUALITY: PASS/FAIL — <evidence>
Verdict: FINDING | DROP | QUEUE | NEAR-MISS | DUPLICATE — <reason>

## Evidence / artifacts
- PoC: <path>
- Patch: <path>
- Tests: <command + result>
- Logs/output: <path>
