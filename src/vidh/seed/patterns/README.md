# Seed pattern library

This is the reusable **second-pass pattern library** the harness runs over every target
(see `METHODOLOGY.md` §Step 5 and `templates/PATTERN-CARD-SCHEMA.md`).

## Provenance

The 13 seed cards are adapted from the operator's `cve-hunt-tracker/patterns/cards/`
snapshot (2026-12-28), with:

- YAML frontmatter added (id, title, cwes, applies_to, attack_surfaces, impact_gate,
  surface_tags, source);
- section headings normalized to the nine sections required by `PATTERN-CARD-SCHEMA.md`;
- an `## Evidence to capture` section added and `## References` retaining the original
  cross-links.

Original cards and worked examples remain attributable to `cve-hunt-tracker`. Add new cards
by following `templates/PATTERN-CARD-SCHEMA.md`; the loader validates every card on load and
`vidh card validate` fails on schema violations.

## Surface tags

`surface_tags` drives applicability selection during `vidh audit start`:

- `web_sessions` — web app + sessions
- `url_fetch` — URL-taking features (webhooks, remote import, provider/model URLs, ...)
- `parsers_files` — parsers, file handling, archives, uploads
- `oauth` — OAuth / OIDC / JWT / SSO
- `mcp_agent` — MCP / agent tool surfaces
- `always` — card 13 (recent-fix bypass mining) runs on every target
