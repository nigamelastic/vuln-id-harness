# Agent orchestration

`vidh` is agent-agnostic. You can run a brief manually with any model/agent, or let the
harness run your host coding-agent CLI with the brief on stdin. Every task gets a fresh
context, a role-scoped tool grant, methodology excerpts, untrusted-input quarantine, a
wall-clock budget, a run ledger row, and an artifact. The result is returned in a
structured fenced block that the harness validates and applies through the same audited
workflow functions the CLI uses.

## End-to-end flow

```bash
# 1. Target + audit plan + card checklist
uv run vidh intake add owner/repo --channel github-pvr --contact <url> --ecosystem pypi \
  --audit-commit <sha> --latest-tag <tag>
uv run vidh audit start owner/repo

# 2. Sweep agent: run + ingest structured result (hypotheses, candidates, card outcomes)
uv run vidh agent run owner/repo --role sweep \
  --backend-cmd "<your-agent-cli> --non-interactive" \
  --task-ref sweep-1 --timeout 900 --ingest

# 3. Verify a candidate: verifier brief includes the candidate (quarantined) + lab paths
uv run vidh agent run owner/repo --role poc-verifier --finding FIND-repo-001 \
  --backend-cmd "<your-agent-cli> --non-interactive" \
  --task-ref verify-1 --timeout 600 --ingest

# 4. Inspect runs (and mark hung tasks stale)
uv run vidh agent runs owner/repo --json
uv run vidh agent runs owner/repo --mark-stale 3600
uv run vidh agent grants
```

`--ingest` applies the result right after a completed run; alternatively run
`vidh agent ingest <target> <run-id>` later. Only `completed` runs can be ingested, and a
run can be ingested at most once.

For manual use (no host-agent CLI), save the agent's JSON result to a file and ingest it:

```bash
vidh agent check-result --role sweep --file result.json   # validate only (no workspace mutation)
vidh agent ingest owner/repo --role sweep --file result.json
# or pipe stdin:
cat result.json | vidh agent ingest owner/repo --role sweep --file -
```

The file may contain the raw JSON object or a fenced ` ```json vidh-result ` block.

## One-command pipeline

`vidh agent pipeline` chains the steps above into one invocation:

```bash
uv run vidh agent pipeline owner/repo \
  --backend-cmd "<your-agent-cli> --non-interactive" \
  --timeout 900 --verify
```

1. **sweep** agent task → ingest (hypotheses, candidates, card outcomes).
2. With `--verify`, for each new candidate: if a lab is staged at
   `labs/<id>/lab.json` and the candidate is `TRIAGED`/`REPRODUCED`, run
   `vidh verify run` (local-only network guard, captured observed output), then run the
   **poc-verifier** agent with the quarantined finding in its brief and ingest the verdict.
   Per-candidate failures (no lab, no output, denied verdict) are recorded in the JSON
   summary and do not abort the remaining candidates.
3. With `--report`, run the **report-writer** agent for any `FINDING` candidates and
   ingest report generation (skipped with a note when there are no FINDINGs).

The pipeline never auto-gates candidates: `REPRODUCED` + a verifier verdict is as far as it
goes. The four-gate `vidh candidate gate` step (counterevidence, CVSS, novelty, patch)
remains an explicit operator action. A failed/timed-out sweep aborts the pipeline (exit 1)
with the JSON summary still printed.

## Roles and tool grants

| Role | Filesystem | Shell | Network | Allowed tools |
|---|---|---|---|---|
| `sweep` | read-only | local tests only | none | `read_file`, `search`, `run_local_tests`, `ledger_query` |
| `poc-verifier` | read-only | lab PoC only | localhost only | `read_file`, `search`, `run_lab_poc`, `ledger_query` |
| `chain-analyst` | read-only | none | none | `read_file`, `ledger_query` |
| `report-writer` | read-only | none | none | `read_file` |

`assert_tool_allowed(role, tool)` enforces the allowlist in the harness; the grants are
also written into every brief. External agent CLIs remain operator-supplied and must honour
the declared grant — for example, run `report-writer` with a CLI that has no shell/filesystem
write tools. The brief for the `report-writer` explicitly says it has no shell or network.

## Structured result contract

Each role brief ends with a **Required output contract** section: the agent must finish its
response with exactly one fenced block tagged `json vidh-result` containing one JSON object.
Use the last such block if the agent emits several. Plain ` ```json ` blocks are ignored.

### sweep → `SweepAgentResult`

```json vidh-result
{
  "kind": "sweep",
  "hypotheses": [
    {"id": "H-01", "title": "Concrete testable hypothesis", "source": "card-13", "status": "open", "notes": ""}
  ],
  "candidates": [
    {
      "ref": "C1",
      "title": "One-line candidate title",
      "class": "CWE-918 SSRF",
      "component": "path/file.py:42",
      "source": "card-03",
      "summary": "What is wrong, where, who can trigger it.",
      "preconditions": "Attacker position / required config / reachability.",
      "root_cause": "Why the control fails.",
      "attacker_gain": "Named concrete attacker gain.",
      "bypass": false
    }
  ],
  "card_outcomes": [
    {
      "card": "03-ssrf-egress-redirects",
      "result": "PASS",
      "surfaces": ["surfaces checked"],
      "variants": ["variants tried"],
      "reason": "",
      "candidate_refs": ["C1"]
    }
  ],
  "notes": "Anything a human reviewer should know."
}
```

Ingestion rules:

- Every card id must exist in the workspace pattern library; unknown cards reject the whole
  result **before** any mutation.
- `PASS` requires at least one `candidate_refs` entry; `SKIP` requires a `reason`;
  duplicate candidate refs or duplicate card entries are rejected.
- Candidates are created as `FIND-<slug>-NNN.md` via `candidate_new`. If a candidate has a
  non-empty `summary` (and component) it is advanced `LEAD → TRIAGED` via the normal state
  machine; otherwise it stays `LEAD`.
- Card outcomes are recorded through `audit_card` (same validation as the CLI: `PASS` maps
  refs to the new finding ids, `SKIP` needs a reason).
- Hypotheses with an existing `id` update that row; new ones are appended with generated
  `H-NN` ids if no id is given.

### poc-verifier → `VerifierAgentResult`

```json vidh-result
{
  "kind": "verifier",
  "finding_id": "FIND-repo-001",
  "verdict": "confirmed",
  "reproduces": true,
  "control_safe": true,
  "notes": "How you re-ran the local PoC from a fresh context and what you observed."
}
```

- `verdict` is `confirmed` or `denied`; `confirmed` requires `reproduces: true`; `notes` must
  be non-empty.
- Ingestion records the verdict in the finding's `verifier_verdict` frontmatter field (with
  the run id) and journals it. It **does not** advance the candidate state; the gate command
  remains the only path to `GATED`/`FINDING`.
- Terminal candidates (`FINDING`, `DROP`, `QUEUE`, `NEAR-MISS`, `DUPLICATE`, `KNOWN`) reject
  verdict ingestion.

### chain-analyst → `ChainAgentResult`

```json vidh-result
{
  "kind": "chain",
  "chains": [
    {
      "finding_ids": ["FIND-repo-001", "FIND-repo-002"],
      "link_evidences": ["Verified local evidence that links finding 1 to finding 2"],
      "end_state_impact": "End-state impact (scored by end state; never sum CVSS)",
      "combined_cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"
    }
  ],
  "notes": ""
}
```

Applied through `chain_add`: members must be `GATED`/`FINDING`, exactly one verified link
evidence per consecutive pair (placeholders rejected), end-state impact required, no CVSS
summing, reports never merged.

### report-writer → `ReportAgentResult`

```json vidh-result
{
  "kind": "report",
  "finding_ids": ["FIND-repo-001"],
  "notes": "Review notes; the harness renders the 10-section report locally."
}
```

Applied through `report gen`: every id must be a `FINDING` (pre-validated before rendering
anything), and the normal report validation + one-root-cause guard apply.

## Budgets, artifacts, and stale runs

- `AgentBudget(max_turns, max_wall_sec, stale_after_sec)` — CLI: `--max-turns`, `--timeout`,
  `--stale-after`. Wall-clock expiry kills the subprocess and records `timed-out` (not
  ingestable). Non-zero exit records `failed`. Backend exceptions are recorded as `failed`
  without corrupting the ledger.
- Each run records `agent_runs` (`brief_path`, `artifact_path`, `stdout`, `ingested_at`) and
  writes `briefs/<role>-run-<id>.md` plus `agent_runs/run-<id>.md` (stdout, stderr, brief).
- Running a new task marks older `running` rows older than `stale_after_sec` as `stale`
  (`detail` records why); `vidh agent runs --mark-stale N` does the same on demand.
- Stored stdout is capped at 20 KB per run.

## Safety properties

- Ingestion never writes arbitrary files, URLs, or commands — only validated objects are
  applied through existing workflow functions (state machine, card rules, chain checks,
  report guards).
- Complete result validation happens before side effects where possible: unknown cards,
  bad refs, and duplicate entries reject the whole sweep result with nothing changed.
- Ingested results are journaled (`agent.ingest`, `agent.ingest.verdict`) and tied to the
  run id; double ingestion is refused.
- Findings and excerpts in briefs are quarantined as untrusted data; methodology excerpts
  and the output contract are trusted harness text.
