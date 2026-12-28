# Examples

## Stub agent (try the pipeline without an LLM)

`stub-agent.py` reads a vidh role brief on stdin and prints a canned structured
`json vidh-result` block, mimicking a host coding-agent CLI. Use it to see the full
sweep → verify → verifier flow end-to-end:

```bash
uv sync --dev
uv run vidh init
uv run vidh intake add acme/widget --channel github-pvr \
  --contact https://github.com/acme/widget/security/advisories/new \
  --ecosystem pypi --audit-commit <sha> --latest-tag v1.0.0
uv run vidh audit start acme/widget

# stage a trivial local PoC for the first candidate (FIND-widget-001 will be created by the stub sweep)
mkdir -p workspaces/widget/labs/FIND-widget-001/poc
cat > workspaces/widget/labs/FIND-widget-001/poc/test_poc.py <<'PY'
print("VULN-MARKER: internal fetch reached local canary")
PY
cat > workspaces/widget/labs/FIND-widget-001/lab.json <<'JSON'
{"name": "FIND-widget-001", "command": ["{python}", "poc/test_poc.py"],
 "cwd": "labs/FIND-widget-001", "poc_path": "labs/FIND-widget-001/poc/test_poc.py",
 "timeout_sec": 30}
JSON

uv run vidh agent pipeline acme/widget \
  --backend-cmd "python examples/stub-agent.py" --verify
uv run vidh audit status acme/widget --json
uv run vidh dashboard
```

Expected: sweep ingest creates `FIND-widget-001` (TRIAGED) and `FIND-widget-002` (LEAD),
the lab PoC is captured as observed output, and the stub verifier's `confirmed` verdict is
recorded in the finding's `verifier_verdict`. Gate/report steps remain manual (see
`docs/run-an-audit.md`).

The stub only implements the `sweep` and `poc-verifier` roles with canned demo data — it
does not inspect target code and must not be used for real findings.

## Dashboard

```bash
uv run vidh dashboard            # text overview
uv run vidh dashboard --json     # machine-readable
uv run vidh doctor               # environment/workspace health checks
```

## Shell completion

Completion is enabled by default: `vidh --install-completion` installs completion for your
current shell (Typer handles zsh/bash/fish/powershell generation).
