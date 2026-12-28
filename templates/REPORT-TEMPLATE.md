# <Title: specific root cause>

> DRAFT — prepared by vidh. HUMAN REVIEWS AND SUBMITS via the target's documented private channel.
> Never open a public issue/PR with vulnerability details.

## 1. Summary
One paragraph: what, where, impact.

## 2. Affected component / version
- Project: <owner/name>
- Component: <file/module/route>
- Audited commit: <sha> (date)
- Latest release/tag checked: <tag @ sha> (date)
- Affected versions: <observed; "to be confirmed by maintainers" for full range>
- Deployment / config preconditions: <default/non-default; flags; auth mode>

## 3. Preconditions / threat model
- Attacker position: <unauth / low-priv authenticated / admin / local-user>
- User interaction: <none / required>
- Scope: <same tenant / cross-tenant / cross-user / server-side>

## 4. Impact
Concrete attacker gain (what can be read/modified/executed, whose data, what boundary is crossed).
No speculation; only observed impact.

## 5. Proof of concept (local, deterministic)
Numbered steps with exact commands / test code run against a local lab.
```
<commands>
```
**Observed (vulnerable):**
```
<output>
```
**Expected (safe / after fix):**
```
<output>
```

## 6. Root cause
File:line references and explanation of the missing/mismatched control.

## 7. Suggested fix + regression test
Minimal fix (diff or description). Regression test that fails unpatched and passes patched.
(Attach patch/test files; include test command + result.)

## 8. Severity (CVSS) + CWE
- CVSS: <vector> (v3.1 / v4.0 per project policy)
- Per-metric justification: <...>
- Calibrated against: <project advisory anchor(s)>
- CWE: <CWE-...>

## 9. Duplicate / prior-art check
- Searched: <GitHub issues/PRs open+closed, repo advisories, OSV/NVD, local dataset>
- Related but distinct: <links + why different / why this is a bypass with proof>
- Novelty assessment: <...>

## 10. Disclosure / credit
- Intended channel: <per intake.yaml; PVR/email/VDP>
- Reporter credit: `nigamelastic` (Kshitij Nigam) (unless otherwise requested)
- AI assistance: <disclose per project policy>
- Note: please request/assign a CVE via the project's CNA process if accepted.
