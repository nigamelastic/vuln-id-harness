# Audit state schemas (machine-readable)

Schemas are enforced with pydantic. This doc is the human-readable contract; the code models
must match it.

## intake.yaml (per target)
```yaml
schema_version: 1
target:
  repo: "owner/name"
  url: "https://github.com/owner/name"
  package_ecosystem: "npm|pypi|go|...|unknown"
  default_branch: "main"
scope:
  audit_commit: "<sha>"
  latest_release_tag: "<tag>"
  latest_release_commit: "<sha>"
  in_scope: ["source", "local-lab"]
  out_of_scope: ["third-party-hosts", "production", "social-engineering"]
disclosure:
  channel: "github-pvr"          # github-pvr | email | vdp | other
  contact: "<url or email>"
  policy_url: "<url>"
  cna: "<name or unknown>"
  cvss_version: "3.1|4.0|unspecified"
  ai_disclosure_required: true|false|unknown
  human_submits: true             # MUST be true
constraints:
  local_labs_only: true           # MUST be true
  no_public_poc: true             # MUST be true
  impact_only: true               # MUST be true
  one_root_cause_per_report: true # MUST be true
```
Validation: refuse intake if no disclosure channel/contact can be evidenced; force the four
constraint booleans to true (reject false).

## plan.json (per audit)
```json
{
  "schema_version": 1,
  "target": "owner/name",
  "audit_commit": "<sha>",
  "status": "planned|running|complete",
  "hypotheses": [
    {"id":"H-1","title":"...","source":"fix-mining|card-13|surface","status":"open|confirmed|dropped","notes":""}
  ],
  "applicable_cards": ["01-authn-session-identity", "..."],
  "card_outcomes": [
    {"card":"03-ssrf-egress-redirects","surfaces":["..."],"variants":["..."],"result":"PASS|FAIL|SKIP","reason":"","candidate_ids":["FIND-x-001"]}
  ]
}
```

## Finding frontmatter (FIND-*.md)
```yaml
id: FIND-<target>-NNN
target: owner/name
status: LEAD|TRIAGED|REPRODUCED|FIX-TESTED|GATED|FINDING|DROP|QUEUE|NEAR-MISS|DUPLICATE|KNOWN
class: "CWE-..."
component: "file:line"
audit_commit: "<sha>"
latest_release_checked: "<tag@sha>"
source: "hypothesis | card-XX | fix-mining @ commit"
confidence: High|Medium|Low|null
cvss: "<vector or null>"
gates:
  real: null|pass|fail
  novel: null|pass|fail
  impact: null|pass|fail
  quality: null|pass|fail
poc_path: "<path or null>"
patch_path: "<path or null>"
regression_result: "<text or null>"
verifier_verdict: "<text or null>"
attacker_gain: "<text or null>"
novelty_checked_at: "<timestamp or null>"
bypass: false
human_override: "<name: reason or null>"
created_at: "<iso or null>"
updated_at: "<iso or null>"
```
Validation: `status=FINDING` => all gates pass, confidence in {High,Medium}, cvss non-null,
counterevidence section present, PoC observed-output present, poc_path present, patch_path +
regression_result present, novelty record present, verifier_verdict present, attacker gain
passes the impact-only filter, fix-verification record present when `bypass: true`.

## ledger.sqlite (tables, summary)
- `targets(repo PRIMARY KEY, url, disclosure_channel, contact, policy_url, cvss_version, created_at)`
- `audits(id, repo, audit_commit, latest_tag, status, started_at, finished_at)`
- `findings(id, repo, audit_id, status, class, component, confidence, cvss, file_path, created_at, updated_at)`
- `gate_verdicts(finding_id, gate, verdict, evidence, recorded_at)`
- `card_outcomes(audit_id, card_id, result, reason, surfaces_json, variants_json)`
- `chains(id, repo, finding_ids_json, end_state_impact, combined_cvss, verified)`
- `events(id, ts, actor, action, repo, ref, detail_json)`  -- append-only journal

State transitions are enforced in code (see METHODOLOGY.md §3). The DB is a projection; the
markdown finding file is the human-readable source of evidence.
