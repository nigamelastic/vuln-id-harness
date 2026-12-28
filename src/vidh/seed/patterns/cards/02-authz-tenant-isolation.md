---
id: 02-authz-tenant-isolation
title: authorization / tenant isolation (CWE-863, CWE-862, CWE-639, CWE-612)
cwes:
- CWE-612
- CWE-639
- CWE-862
- CWE-863
applies_to:
- any target with users, roles, workspaces/tenants, or object ids in URLs/params.
attack_surfaces:
- any target with users, roles, workspaces/tenants, or object ids in URLs/params.
impact_gate:
- counts only if a low-privileged user can read/write another user's or another tenant's object (cross-tenant
  read/write), bypass a permission flag, or change another user's role/workspace. Missing checks on non-sensitive
  enumeration endpoints are below the bar.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
- mcp_agent
source: cve-hunt-tracker/patterns/cards/02-authz-tenant-isolation.md
adapted: '2026-12-28'
---

# 02-authz-tenant-isolation

## What to look for

- Authorization checked at creation/join time but not re-checked for live connections, streams,
  caches, or follow-up operations (e.g. a user removed from a chat still receives its messages;
  a removed group member can recreate membership).
- Unscoped object params: `file_id`, `project_id`, `app_id`, `tool_id`, `mcp_server_id`, etc.
  used in a query without filtering by tenant/ownership, so a low-priv user can address another
  user's object by id.
- Permission flags / feature registry rows: an endpoint that reads a flag without enforcing the
  matching permission (e.g. missing `rbac_checks` on skill file/version/binding endpoints when
  `RBAC_ENABLED`).
- Follow-up operations that call a privileged method outside the RBAC interceptor (e.g. REST v1
  collection handlers calling Proxy create/load/describe outside RBAC).
- Role precedence errors: org admin vs team admin vs user; wildcard grants; admin of one
  workspace can act on another.

## Attack variants to try

- Call a privileged operation with a low-priv user's token and another user's object id.
- Mutate another user's config/setting (toggle a flag off/on, delete another user's resource).
- Use an unscoped `file_id`/`project_id` in a GET/PUT to read another tenant's data.

## Local verification

- Build a two-user (or two-tenant) local lab; use the target's own test client/factory.
- Unpatched: low-priv request with victim object id succeeds (observed). Patched: 403/404.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- Single flat-trust deployment (all users share one org) with no cross-user objects.
- The operation is explicitly admin-only and the attacker would need admin (below bar).
- The behavior is intended (e.g. a public listing endpoint) and not an authorization gap.

## Worked examples

- `dify-1` / GHSA-5v7p-9p72-xh6q (CWE-862/863, Med 6.5): console Agent log endpoint let any
  normal member read other users' Agent conversation internals — object fetched without
  per-owner scoping on a follow-up read.
- `dify-2` / GHSA-q9g4-7hw6-frhh (CWE-862/863, High 8.3): MCP tool-provider routes lacked
  admin/owner guard — member could rewrite/authorize/delete workspace MCP providers.
- `milvus-1` / GHSA-43qm-crjv-vg33 (CWE-863, Med 6.3): REST v1 handlers called privileged
  Proxy methods outside the RBAC interceptor (auth at the wrong layer).
- `milvus-2` / GHSA-8fj3-h8vf-rvgc (CWE-863, Med 4.3): REST v2 validated schema before
  authorization — metadata leak (sibling of merged fix #57336, fix-verification shape).
- `localai-2` GHSA-9j89-wg67-fj6m / `localai-3` GHSA-h4pf-7vx2-3ch6 (CWE-863, Med 5.4):
  Ollama-compat + /v1/depth routes and PII detector list bypassed feature/allowlist/quota
  checks because the route lacked the registry/quota enforcement present on siblings.
- `anythingllm-1/2/3` (GHSA-h438-mgx9-g5hc, GHSA-4qw4-h6x9-h6h4, GHSA-c2rc-hg87-r8j5):
  cross-user preset expansion, writable `pfpFilename` mass-assignment exposing another user's
  PFP, agent WS follow-up attachments bypassing `documents.attach`.
- `invokeai-1` GHSA-qqgq-3rm6-vf82, `lobehub-1` GHSA-c7mf-6g6m-2p3r, `lobehub-2`
  GHSA-rpxj-g3g7-pq68, `khoj-3` GHSA-v55m-297g-wxjq — per-object/per-scope checks missing on
  follow-up operations.

## Common false positives

- **Saturated-repo duplicate**: strapi-1/-2 and litellm-1 were real but collided with private
  reports; mlflow-2 was a duplicate. On strapi/mlflow/litellm/open-webui, run §4 duplicate
  check *before* deep PoC work.
- Platform/model-design access (not a missing check) — e.g. an editor role that is documented to
  read project resources is not IDOR; confirm the product's permission model.
- Cross-tenant claim without a tenant boundary in the actual deployment (single-tenant OSS).

## Discipline hooks

- Counterevidence: is the object actually scoped by an ownership filter in a base query/mixin
  you didn't read? Is the role documented to have this access?
- Fix-verification: when a fix adds a check to one handler, enumerate sibling handlers/routes
  calling the same service (milvus-2 sibling pattern; localai-2 route-registry gap).
- Severity: score the *data/action* exposed (secret read-back > metadata existence). Calibrate
  against the project's past IDOR advisories.

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §A (authorization
  state & revocation gaps) and the dataset top CWEs: CWE-863 (45), CWE-862 (20), CWE-639 (13).

- Source: `cve-hunt-tracker/patterns/cards/02-authz-tenant-isolation.md` (adapted 2026-12-28; attribution retained).
