# Run an audit

This guide walks one target from intake to a human handoff package. Everything runs from the
workspace root (the folder where you ran `vidh init`) or pass `--workspace <dir>`.

## 0. Setup

```bash
uv sync --dev
uv run vidh init
uv run vidh doctor      # optional health check: env, ledger, cards, findings, safety gate
```

`vidh init` creates `vidh.yaml`, `ledger.sqlite`, copies the 13 seed cards into `patterns/`,
and creates `workspaces/`. It is safe to re-run.

## 1. Record the target intake

A target must have a documented private disclosure channel. The harness refuses an intake
without one.

```bash
uv run vidh intake add owner/repo \
  --channel github-pvr \
  --contact https://github.com/owner/repo/security/advisories/new \
  --policy-url https://github.com/owner/repo/security/policy \
  --ecosystem pypi \
  --audit-commit <sha> --latest-tag v1.2.3 --latest-release-commit <sha> \
  --cvss-version 3.1 --ai-disclosure true
```

Channels: `github-pvr`, `email`, `vdp`, `other`.

For multiple targets, enqueue them and claim atomically (no double-auditing):

```bash
uv run vidh audit enqueue owner/repo-a
uv run vidh audit enqueue owner/repo-b
uv run vidh audit next --worker alice          # claims oldest queued + starts audit if intake exists
uv run vidh audit queue                         # list status
uv run vidh audit queue --release owner/repo-a  # give a claim back
uv run vidh audit queue --complete owner/repo-a # mark done
```

Add `--offline` to `audit start`/`audit next` to skip clone/network and use existing artifacts.

## 2. Start the audit

```bash
uv run vidh audit start owner/repo
```

This clones the target at the pinned audit commit, fetches published advisories and
security-fix history, heuristically detects surfaces (`web_sessions`, `url_fetch`,
`parsers_files`, `oauth`, `mcp_agent`), selects applicable pattern cards (card 13 always
runs), writes `workspaces/<slug>/plan.json` and `SWEEP-BRIEF.md`, and initialises every
card outcome (non-applicable cards are `SKIP` with a reason).

You can add/override surface tags with repeated `--surface web_sessions --surface url_fetch`.

Optionally render a fresh-context role brief (the brief contains tool grants, target
context, applicable cards, hard constraints, and quarantines any excerpt you pass):

```bash
uv run vidh brief render owner/repo --role sweep
uv run vidh brief render owner/repo --role poc-verifier --finding FIND-repo-001
```

Roles: `sweep`, `poc-verifier`, `chain-analyst`, `report-writer`. Briefs include the
role's tool grant, applicable cards, the authoritative methodology excerpts for that role,
hard constraints, and any excerpts (or a `--finding` file) wrapped in untrusted-data
envelopes.

## 3. Sweep and record card outcomes

Work the brief, then record every card outcome — no silent skips:

```bash
uv run vidh audit card owner/repo 13-recent-fix-bypass-mining --result PASS \
  --surface "git log security fixes" --variant "header control char" \
  --candidate-id FIND-repo-001
uv run vidh audit card owner/repo 09-secrets-info-exposure --result FAIL --surface "serializers"
uv run vidh audit card owner/repo 01-authn-session-identity --result SKIP --reason "no session surface"
```

Rules: `PASS` requires at least one existing `--candidate-id`; `SKIP` requires `--reason`.

## 4. Create and verify a candidate

```bash
uv run vidh candidate new owner/repo \
  --title "Sibling URL fetch bypasses the SSRF guard" \
  --class "CWE-918 SSRF" \
  --component src/fetch.py:42 \
  --source card-03 \
  --summary "..." --preconditions "..." --root-cause "..." \
  --bypass        # only if this is a bypass of a published fix

uv run vidh candidate advance owner/repo FIND-repo-001 TRIAGED \
  --hypothesis "..." --sink src/fetch.py:42
```

Scaffold the local lab (optional helper):

```bash
uv run vidh lab init owner/repo FIND-repo-001 --compose
```

This writes `labs/<id>/poc/README.md`, `lab.example.json`, `identities.json` (two synthetic
identities in different tenants), and optionally a `docker-compose.yml` starter whose ports
bind to `127.0.0.1` only. Write your deterministic, local-only PoC, then copy
`lab.example.json` to `lab.json` and point `command`/`poc_path` at it.

```bash
uv run vidh verify run owner/repo FIND-repo-001
```

`verify run` validates the lab spec (local hosts only; no metadata endpoints; cwd/poc
contained in the workspace), runs the PoC with a sanitized environment (no operator secrets)
behind a blocking localhost-only proxy, and captures observed output into the finding
(`TRIAGED -> REPRODUCED`). Any non-local request is refused and logged as a canary hit.

## 5. Novelty check and gate

```bash
uv run vidh dup-check owner/repo FIND-repo-001            # read-only online battery
# offline / recorded:
uv run vidh dup-check owner/repo FIND-repo-001 --offline --results-file novelty.json
```

Then record four gates + mandatory disciplines:

```bash
uv run vidh candidate gate owner/repo FIND-repo-001 \
  --real pass --novel pass --impact pass --quality pass \
  --attacker-gain "..." \
  --counterevidence "..." --confidence High \
  --confidence-rationale "..." --severity-change "..." \
  --cvss "CVSS:3.1/..." --cvss-justification "..." \
  --cvss-anchors "..." --cvss-checks "..." \
  --verifier-verdict "..." \
  --patch patches/FIND-repo-001.patch \
  --regression-result "fails unpatched / passes patched" \
  --disposition finding
```

For `--bypass` candidates also pass `--fix-original`, `--fix-retest`, `--fix-adjacent`,
`--fix-depth surface|root-cause`, `--fix-verdict`.

If any gate fails, pass `--disposition drop|queue --reason "..."` instead. All validation
runs before anything is written; an invalid gate leaves the finding unchanged.

## 6. Report and hand off (human submits)

```bash
uv run vidh report gen owner/repo FIND-repo-001
uv run vidh handoff owner/repo
```

`handoff/FIND-repo-001/` contains `REPORT.md`, `POC/`, `PATCH.diff`, `CHECKLIST.md`,
`SUBMISSION-STEPS.md`, `metadata.json`. The harness never creates `SIGNED-OFF` and has no
network submission path. A human reviews, creates `SIGNED-OFF` themselves, and submits via
the documented private channel.

## 7. Close the loop

```bash
uv run vidh audit report owner/repo            # aggregate AUDIT-REPORT.md (needs all cards resolved to mark complete)
uv run vidh audit status owner/repo --json
uv run vidh export findings --output FINDINGS.md
uv run vidh ledger sync --online               # read-only external advisory state refresh (needs advisory_url in finding frontmatter)
uv run vidh learn add --target owner/repo --kind confirmed --title "..." --lesson "..." --refs "FIND-..."
uv run vidh learn list --target owner/repo
```

To record a verified attack chain (never merges reports, end-state scored, no CVSS sum):

```bash
uv run vidh chain add owner/repo --ids FIND-repo-001,FIND-repo-002 \
  --link-evidence "FIND-repo-001 response body feeds FIND-repo-002 credential read" \
  --end-state-impact "SSRF -> cloud metadata credential read"
```

## Using an external agent CLI (optional)

```bash
export VIDH_AGENT_CMD="<your-agent-cli> --some-flag"   # or pass --backend-cmd
uv run vidh agent run owner/repo --role sweep --task-ref sweep-1 --timeout 600 --ingest
uv run vidh agent run owner/repo --role poc-verifier --finding FIND-repo-001 --ingest
# or chain sweep -> (verify + verifier) -> (report) in one command:
uv run vidh agent pipeline owner/repo --timeout 900 --verify
uv run vidh agent ingest owner/repo run-3                # or ingest a completed run later
uv run vidh agent runs owner/repo --json
uv run vidh agent runs owner/repo --mark-stale 3600     # kill/mark-stale path for hung tasks
uv run vidh agent grants
```

The brief is passed on stdin; the runner enforces the role's wall-clock budget, records the
run in `ledger.sqlite` (`agent_runs`) and `agent_runs/run-<id>.md`, and marks stale runs.
Agents end with a fenced `json vidh-result` block described in
[`docs/agent-orchestration.md`](agent-orchestration.md); `--ingest` (or `vidh agent ingest`)
validates it strictly and applies it through the audited workflow functions (sweep
hypotheses/candidates/card outcomes, verifier verdict, verified chains, or report
generation). Only completed runs can be ingested, and only once.
