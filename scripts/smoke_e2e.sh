#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/vidh-smoke.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

cd "$TMP"
VIDH=(uv run --project "$ROOT" vidh)
PYTHON=(uv run --project "$ROOT" python)

echo "== init =="
"${VIDH[@]}" init >/dev/null
"${VIDH[@]}" intake add acme/widget \
  --channel github-pvr \
  --contact https://github.com/acme/widget/security/advisories/new \
  --ecosystem pypi --audit-commit deadbeef --latest-tag v1.0.0 >/dev/null
"${VIDH[@]}" audit start acme/widget --offline --surface web_sessions >/dev/null

echo "== stage lab =="
mkdir -p workspaces/widget/labs/FIND-widget-001/poc
cat > workspaces/widget/labs/FIND-widget-001/poc/test_poc.py <<'PY'
print("VULN-MARKER: internal fetch reached local canary")
PY
cat > workspaces/widget/labs/FIND-widget-001/lab.json <<'JSON'
{"name":"FIND-widget-001","command":["{python}","poc/test_poc.py"],"cwd":"labs/FIND-widget-001","poc_path":"labs/FIND-widget-001/poc/test_poc.py","timeout_sec":30}
JSON

echo "== agent pipeline (stub) =="
"${VIDH[@]}" agent pipeline acme/widget --backend-cmd "${PYTHON[*]} $ROOT/examples/stub-agent.py" --verify >/tmp/vidh-smoke-pipeline.json

echo "== dup-check + gate + report + handoff =="
cat > /tmp/vidh-smoke-dup.json <<'JSON'
{"queries":["repo:acme/widget fetch_url SSRF","OSV pypi:widget"],"matches":"none","assessment":"No prior report found for this exact sink.","checked_at":"2027-01-01"}
JSON
"${VIDH[@]}" dup-check acme/widget FIND-widget-001 --offline --results-file /tmp/vidh-smoke-dup.json >/dev/null
mkdir -p workspaces/widget/patches
cat > workspaces/widget/patches/FIND-widget-001.patch <<'PATCH'
--- a/src/fetch.py
+++ b/src/fetch.py
@@
- requests.get(url)
+ requests.get(url, allow_redirects=False, timeout=5)  # plus SSRF guard
PATCH
"${VIDH[@]}" candidate gate acme/widget FIND-widget-001 \
  --real pass --novel pass --impact pass --quality pass \
  --attacker-gain "SSRF to internal metadata endpoints via user-controlled URL." \
  --counterevidence "Endpoint may be admin-only in some deployments." \
  --confidence High --confidence-rationale "Deterministic local PoC reproduced; no guard on this sink." \
  --severity-change "Lower if admin-only; higher if response body is returned." \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" \
  --cvss-justification "AV:N AC:L PR:L UI:N S:U C:H internal data I:N A:N" \
  --cvss-anchors "Similar to project SSRF advisories scored High/6.5-7.7." \
  --cvss-checks "No RCE claimed; no WAF assumed; local PoC only." \
  --verifier-verdict "confirmed: reproduced locally, safe control stayed safe" \
  --patch patches/FIND-widget-001.patch \
  --regression-result "fails unpatched / passes patched" \
  --disposition finding --reason "All four gates pass" >/dev/null
"${VIDH[@]}" report gen acme/widget FIND-widget-001 >/dev/null
"${VIDH[@]}" handoff acme/widget >/dev/null

echo "== assertions =="
"${VIDH[@]}" dashboard --json > /tmp/vidh-smoke-dash.json
python3 - <<'PY'
import json, os
p=json.load(open('/tmp/vidh-smoke-pipeline.json'))
d=json.load(open('/tmp/vidh-smoke-dash.json'))
assert p['aborted'] is False
assert any(c['id']=='FIND-widget-001' and c.get('verdict')=='confirmed' for c in p['candidates'])
assert d['totals']['findings_by_status'].get('FINDING') == 1
assert os.path.exists('workspaces/widget/handoff/FIND-widget-001/REPORT.md')
print('smoke ok: FINDING=1, handoff present, verifier confirmed')
PY
