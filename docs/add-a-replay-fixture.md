# Add a replay fixture

Replay fixtures are offline regression proofs that the whole pipeline turns a known filed
finding into the expected `FINDING`, 10-section report, and human handoff package.

Exit criteria to keep in mind: fixtures must be **sanitized** (no live secrets, no
third-party host traffic) and **local-only**.

## Directory layout

```
fixtures/<target>-<n>-<short-slug>/
  fixture.json
  poc/<test_script>.py          # self-contained local PoC (stdlib only preferred)
  patch/<fix>.patch             # tested patch (provenance from tracker or written here)
```

## `fixture.json` keys

| Key | Meaning |
|---|---|
| `name` | Unique fixture name (matches directory) |
| `description` | Provenance + sanitization note |
| `intake` | `repo`, `url`, `ecosystem`, `audit_commit`, `latest_tag`, `latest_release_commit`, `channel`, `contact`, `policy_url`, `cna`, `cvss_version`, `ai_disclosure` |
| `surfaces` | Surface tags used for `audit start` (e.g. `["web_sessions"]`) |
| `candidate` | `title`, `class`, `component`, `source`, `summary`, `preconditions`, `root_cause`, `attacker_gain`, `bypass` (bool) |
| `lab` | `command` (use `"{python}"` placeholder), `cwd` (`labs/{finding_id}`), `poc_path`, `timeout_sec` |
| `poc_dir` | PoC directory inside the fixture (usually `poc`) |
| `observed_contains` | Substrings that must appear in captured PoC output |
| `patch_file` | Patch path relative to the fixture dir |
| `gate` | `gates` (`real/novel/impact/quality`), `confidence`, `counterevidence` (strongest_case_against/rationale/severity_change), `cvss`, `cvss_justification`, `cvss_anchors`, `cvss_checks`, `verifier_verdict`, `novelty` (queries/matches/assessment/checked_at), `patch`, `regression_result`, `disposition`, plus `fix_verification` when `bypass: true` |
| `expected` | `status`, `gates`, `cvss`, `advisory` (GHSA), `report_sections: 10`, `handoff_files` |

## PoC script conventions

- Stdlib Python only where possible; **no network access**. If you need to demonstrate an
  SSRF/network behavior, stand up a loopback `http.server` on `127.0.0.1` inside the script.
- The script runs with the lab's cwd, with a blocking localhost-only proxy and a sanitized
  environment (no operator secrets). `{python}` is replaced with the running interpreter.
- Preferred style: the test asserts the **safe** contract and fails on vulnerable code,
  printing the observed violation. Support `--check-fixed` to run the same assertions
  against the patched logic and exit 0.
- Keep outputs grep-able for `observed_contains` (e.g. `FAILED: ...`, `ESCAPED FILE: ...`).
- For pickle/exec-style proof, use a harmless local marker callable (no shell commands, no
  weaponized payloads). For metadata SSRF, use `VIDH_METADATA_CANARY` or a loopback canary.
- Clean up temporary files you create inside the lab cwd.

## Steps

1. Create the fixture directory and add `poc/` + `patch/` files.
2. Write `fixture.json` with all keys above.
3. Run `uv run vidh replay fixtures/<your-fixture>`; iterate until `"passed": true`.
4. Run your PoC with `--check-fixed` to confirm the patched logic flips the outcome.
5. Add the case to `FIXTURE_CASES` in `tests/test_replay.py` (and update
   `fixtures/README.md`).
6. Run `uv run pytest` and `make replay`.

## Negative fixtures

To prove a gate failure resolves correctly, copy an existing fixture, change a gate to
`"fail"`, set `"disposition": "drop"` (or `"queue"`) with a `reason`, and set `expected`
to that status/gates without `report_sections`/`handoff_files`. Replay will assert the
non-FINDING resolution and that no report is generated (covered by
`test_replay_negative_fixture_resolves_drop`).
