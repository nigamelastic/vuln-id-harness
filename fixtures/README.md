# Replay fixtures

Offline regression fixtures derived from real filed findings. Each fixture is a sanitized
copy of a public/filed report shape (no live secrets, no third-party targets) and runs
end-to-end with `vidh replay <fixture-dir>` without network access.

| Fixture | Class | Derived from |
|---|---|---|
| `jupyterhub-1-next-url-htab/` | recent-fix bypass, CWE-601 open redirect (HTAB in `next`) | jupyterhub-1 / GHSA-9fxc-85w6-756f |
| `ragflow-2-scored-switch-ssrf/` | SSRF sibling-sink gap, CWE-918 | ragflow-2 / GHSA-5ppm-68pm-5jvw |

`replay` scaffolds a throwaway workspace, runs intake → audit start → candidate → local lab
PoC (`vidh verify run` with the local-only network guard) → fix-test evidence → offline
duplicate check → four-gate `candidate gate` → `report gen` → `handoff`, then asserts the
expected verdicts, report sections, and handoff files.

PoC scripts are self-contained local replicas of the vulnerable logic (they do not clone or
contact the upstream projects). Patches under each fixture's `patch/` are the operator's real
tested patches from `cve-hunt-tracker`, included for provenance.

Run both:

```bash
make replay
```
