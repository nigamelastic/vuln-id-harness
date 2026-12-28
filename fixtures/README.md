# Replay fixtures

Offline regression fixtures derived from real filed findings. Each fixture is a sanitized
copy of a filed report (no live secrets, no third-party targets) and runs end-to-end with
`vidh replay <fixture-dir>` without network access.

| Fixture | Class (primary CWE) | Derived from |
|---|---|---|
| `jupyterhub-1-next-url-htab/` | CWE-601 open redirect — recent-fix bypass (HTAB in `next`) | jupyterhub-1 / GHSA-9fxc-85w6-756f |
| `ragflow-2-scored-switch-ssrf/` | CWE-918 SSRF — sibling-sink gap | ragflow-2 / GHSA-5ppm-68pm-5jvw |
| `authentik-1-proxy-header-spoofing/` | CWE-345 header/identity spoofing on auth-exempt paths | authentik-1 / GHSA-85w3-whqc-8x95 |
| `comfyui-1-dataset-prefix-traversal/` | CWE-22 path traversal — incomplete-fix bypass (CVE-2026-92816) | comfyui-1 / GHSA-fv5w-wpwg-gfw5 |
| `label-studio-1-task-password-disclosure/` | CWE-200/522 stored credential read-back | label-studio-1 / GHSA-64rx-jqvf-c955 |
| `sglang-2-magi2-pickle-rce/` | CWE-502 deserialization RCE (harmless marker payload) | sglang-2 / GHSA-4h34-5pgw-wqp4 |
| `khoj-2-magic-link-login-csrf/` | CWE-352 login CSRF / session swap | khoj-2 / GHSA-qrxf-5rc8-pmwh |
| `invokeai-1-private-style-preset-idor/` | CWE-639/863 cross-user IDOR | invokeai-1 / GHSA-qqgq-3rm6-vf82 |

8 fixtures covering 8 primary CWE classes (acceptance target: ≥8 fixtures, ≥6 classes).

## What `vidh replay` does

1. Scaffolds a throwaway workspace (or `--workspace DIR`).
2. Runs intake → `audit start --offline` → `candidate new` → advance `TRIAGED`.
3. Stages the fixture PoC in `labs/<finding-id>/` and runs `vidh verify run` under the
   local-only network guard; checks `observed_contains` markers in captured output.
4. Copies the fixture patch, records the offline duplicate check, runs `candidate gate`
   with the fixture's four gates + counterevidence + CVSS + verifier (+ fix verification).
5. Asserts the expected status/gates/CVSS; for `FINDING` runs `report gen` (10 sections)
   and `handoff` (expected files, **no** `SIGNED-OFF` created).
6. Prints a JSON summary (`passed`, `checks`, `errors`, `finding_id`, `status`, ...).

```bash
vidh replay fixtures/<name>            # temp workspace, cleaned up
vidh replay fixtures/<name> --keep     # keep temp workspace for inspection
vidh replay fixtures/<name> --workspace ./tmp-demo
make replay                            # run every fixture
```

## Sanitization and PoC conventions

- PoCs are self-contained local replicas of the vulnerable logic (stdlib Python, loopback
  only, no upstream clone, no third-party hosts). They assert the safe contract and fail
  on vulnerable code, printing the observed violation; `--check-fixed` runs the same
  assertions against the patched logic and passes.
- The pickle fixture (`sglang-2`) uses a harmless local marker callable, never shell
  commands. The comfyui fixture writes only inside a temp sandbox in the lab cwd.
- Patches under each fixture's `patch/` are the operator's real tested patches from
  `cve-hunt-tracker`, included for provenance (see `NOTICE`).
- How to add a fixture: `docs/add-a-replay-fixture.md`.
