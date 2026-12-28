# Add a pattern card

Pattern cards are the reusable second-pass hunt units (one file per vulnerability class).
They are validated on load — an invalid card fails `vidh card validate` and blocks the
next audit, so keep new cards clean.

## Where cards live

- Workspace copy (what `vidh audit start` actually loads): `<workspace>/patterns/cards/*.md`
- Bundled seed (copied on `vidh init`): `src/vidh/seed/patterns/cards/*.md`

Add a card to your workspace to use it immediately; add it to the seed (and `NOTICE` if
adapted from elsewhere) to ship it with the harness. A new card added via the schema is
picked up automatically on the next `vidh audit start`.

## Card format

Follow `templates/PATTERN-CARD-SCHEMA.md`. The file is named `<id>.md`; `id` in frontmatter
must equal the filename stem.

```markdown
---
id: 14-custom-web-check
title: Describe the vulnerability class in one line
cwes:
  - CWE-999
applies_to:
  - any target with the relevant feature
attack_surfaces:
  - HTTP routes
impact_gate:
  - counts only when a real boundary is crossed (state the concrete impact)
  - "NOT: hardening-only, performance-only, unreachable or duplicate issues"
surface_tags:
  - web_sessions
source: your-name-or-repo
---

# 14-custom-web-check

## What to look for
Concrete code shapes, sinks, validators, and data flows.

## Attack variants to try
Specific bypass/mutation list (encoding, alt entry points, parser differentials, state edges).

## Local verification
Deterministic local-lab steps with safe canary targets (localhost echo, metadata canary).

## Evidence to capture
Observed vs expected output, exact request/response, file:line references.

## Drop / false-positive conditions
When to stop (by design, config-gated default, perf-only, duplicate, ...).

## Worked examples
Real finding(s) with id + one-line lesson.

## Common false positives
Traps that wasted time.

## Discipline hooks
Counterevidence cues, fix-verification adjacent variants, chaining signals, severity anchors.

## References
CWE/OWASP/ASVS links + prior-art links.
```

## Validation rules (enforced by the loader)

- Frontmatter parses and includes `id`, `title`, `cwes`, `applies_to`, `attack_surfaces`,
  `impact_gate`.
- `id` matches the filename stem; `cwes` are non-empty `CWE-*` values.
- `impact_gate` contains at least one explicit NOT/drop condition.
- All nine sections above exist, are non-empty, and the body contains no `TODO`/`TBD`/
  `FIXME`/`XXX` placeholders.

## `surface_tags` (applicability selection)

`vidh audit start` detects target surfaces (`web_sessions`, `url_fetch`, `parsers_files`,
`oauth`, `mcp_agent`) and selects every card whose `surface_tags` intersect the detected
set. Use `always` for cards that must run on every target (like card 13). Non-applicable
cards are recorded as `SKIP` with a reason so coverage is never silent.

Common tag choices:

- web app + sessions → `web_sessions`
- URL-taking features → `url_fetch`
- parsers / files / archives / uploads → `parsers_files`
- OAuth / OIDC / JWT / SSO → `oauth`
- MCP / agent tool surfaces → `mcp_agent`
- always (method cards) → `always`

## Verify your card

```bash
uv run vidh card validate
uv run vidh card list
uv run vidh audit start <target>     # confirm your card appears in applicable_cards / plan.json
uv run pytest tests/test_cards_audit.py
```

If you ship a new card in the seed library, also add a small test or extend the existing
fixture coverage so CI proves it loads.
