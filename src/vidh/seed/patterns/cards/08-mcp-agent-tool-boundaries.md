---
id: 08-mcp-agent-tool-boundaries
title: MCP/agent (CWE-862, CWE-863)
cwes:
- CWE-862
- CWE-863
applies_to:
- any target with MCP server/client, tool listing vs invocation permission, MCP discovery metadata, stdio/HTTP
  transport auth, or pass-through auth booleans.
attack_surfaces:
- any target with MCP server/client, tool listing vs invocation permission, MCP discovery metadata, stdio/HTTP
  transport auth, or pass-through auth booleans.
impact_gate:
- counts only if an attacker can invoke a tool (or configure one) that the authorizing role/tenant should
  not reach, with real impact (read/write another user's data, privilege escalation, credential use).
  Listing tools the caller may not invoke is below the bar unless invocation also bypasses auth.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- oauth
- mcp_agent
source: cve-hunt-tracker/patterns/cards/08-mcp-agent-tool-boundaries.md
adapted: '2026-12-28'
---

# 08-mcp-agent-tool-boundaries

## What to look for

- Tool listing allowed but tool invocation permission not re-checked (tool advertised in
  `tools/list`, invocation endpoint does not re-validate role/tenant on the tool id).
- Tool name/path resolved from discovery metadata without canonicalization (path traversal,
  duplicate tool names, version negotiation mismatch).
- MCP transport auth: stdio/HTTP transport accepts unauthenticated requests, or
  pass-through auth booleans (e.g. `auth: true` on client config) are not enforced by the
  server.
- Discovery metadata (capabilities, scopes, allowed roles) trusted from client input instead
  of server-side validation.
- MCP client config pass-through (remote server URL/headers from user settings) without
  validation of the target URL/headers.

## Attack variants to try

- User A (member of tenant 1) lists MCP tools of tenant 2 and invokes the tool id directly
  (bypassing the list-only restriction).
- Invoke a tool by path/name variant (`../`, URL-encoded, duplicate names) that resolves to a
  tool the caller lacks permission for.
- Connect a client to a stdio/HTTP MCP server with no auth headers (transport auth missing).

## Local verification

- Minimal local lab: target with MCP client UI; two roles (member/admin); member lists another
  role's tools and invokes the tool id; unpatched it reaches victim data (observed).
- Control: same request with valid role must behave as that role.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The target runs MCP servers in "trust all" mode by design (no auth model).
- Tool invocation is intentionally open (e.g. a public demo MCP with no identity model).

## Worked examples

- `dify-2` / GHSA-q9g4-7hw6-frhh (CWE-862/863, High 8.3): MCP tool-provider routes lacked
  admin/owner guard — a normal member could rewrite/authorize/delete workspace MCP providers
  (tool-management action without the same authz as execution context).
- `anythingllm-1` / GHSA-h438-mgx9-g5hc (CWE-639/74, High 7.6): cross-user slash-command preset
  expansion in chat paths forced `@agent` prompt (agent/tooling invoked under wrong identity).
- `anythingllm-3` / GHSA-c2rc-hg87-r8j5 (CWE-862/863, Med 4.3): agent WebSocket follow-up
  attachments bypassed `documents.attach` permission.

## Common false positives

- An agent action the user explicitly requested in their own session with their own tools (no
  confused deputy / no privilege escalation).
- Tool exposure in a single-user local install with no trust boundary.

## Discipline hooks

- Counterevidence: does the tool invocation re-check the caller's authz (not just the session)?
  Is the tool scoped to the workspace/tenant?
- Fix-verification: list-vs-invoke asymmetry — if listing is guarded, confirm invoke/update/delete
  are too (dify-2). Check WS follow-up paths (anythingllm-3).

## References

- Dify-2: MCP tool-provider routes lack the admin/owner guard (member can rewrite/authorize/
  delete workspace MCP providers).
- AnythingLLM-3: agent WebSocket follow-up attachments bypass documents.attach (agent surface
  permission gap).
- Dataset top CWEs: CWE-862 (4), CWE-863 (6).

- Source: `cve-hunt-tracker/patterns/cards/08-mcp-agent-tool-boundaries.md` (adapted 2026-12-28; attribution retained).
