# Pattern card schema

A pattern card is a reusable, hypothesis-driven hunt unit. One file per vulnerability class.
Seed cards live (ported) in the harness `patterns/cards/` and mirror
`cve-hunt-tracker/patterns/cards/01-13`.

## Required frontmatter (YAML)
```yaml
id: "NN-name"                 # stable id, e.g. 03-ssrf-egress-redirects
title: "..."
cwes: ["CWE-918"]
owasp: ["A01:2025 ..."]       # optional but preferred
applies_to:
  - "URL-taking features (fetch/webhook/import/download/provider/model URLs)"
attack_surfaces:
  - "HTTP client calls"
  - "redirect follow"
impact_gate:
  - "concrete internal reachability / metadata / credential exfil / auth boundary crossed"
  - "NOT: admin-only by-design fetch with no new privilege"
```

## Required sections (markdown body)
1. `## What to look for` — concrete code shapes / sinks / data flows.
2. `## Attack variants to try` — specific bypass/mutation list (encoding, alt entry point,
   parser differential, lifecycle stage, etc.).
3. `## Local verification` — deterministic local-lab steps; safe canary targets (localhost echo,
   metadata canary) — never third-party hosts.
4. `## Evidence to capture` — observed vs expected, exact request/response, file:line.
5. `## Drop / false-positive conditions` — when to stop (by-design, config-gated default with
   no boundary crossed, perf-only, opt-in unreleased surface, duplicate).
6. `## Worked examples` — real findings (id + 1-line lesson). Prefer this workspace's filed
   advisories; sanitize.
7. `## Common false positives` — the traps that wasted time here.
8. `## Discipline hooks` — counterevidence cues, fix-verification adjacent variants, chaining
   signals, severity anchors for this class.
9. `## References` — CWE/OWASP/ASVS/WSTG links + prior-art/dataset links.

## Validation rules (enforced by loader)
- frontmatter parses and required keys present.
- all 9 sections present (non-empty).
- `impact_gate` includes at least one explicit NOT/drop condition.
- no "TODO" / empty placeholders at ship time (CI check).
