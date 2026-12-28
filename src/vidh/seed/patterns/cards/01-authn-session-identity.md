---
id: 01-authn-session-identity
title: auth / session identity (CWE-287, CWE-345, CWE-352, CWE-613)
cwes:
- CWE-287
- CWE-345
- CWE-352
- CWE-613
applies_to:
- any target with header auth, cookie sessions, Basic auth, or JWT validation.
attack_surfaces:
- any target with header auth, cookie sessions, Basic auth, or JWT validation.
impact_gate:
- counts only if an attacker can act as another user (auth bypass, session takeover, stale/revoked identity
  accepted on a follow-up operation) with real impact (read/write another user's data, privilege escalation,
  credential theft). Missing auth on a low-sensitivity endpoint is below the bar.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
- oauth
source: cve-hunt-tracker/patterns/cards/01-authn-session-identity.md
adapted: '2026-12-28'
---

# 01-authn-session-identity

## What to look for

- Identity decided by a different parser than the one that authorizes the operation:
  duplicate headers, header case variants, comma-joined values, whitespace, quoted values.
- Auth flags passed as non-boolean strings ("true") that the auth middleware treats as truthy.
- Revocation not enforced on live sessions/streams/realtime endpoints (revoked JWT or user still
  has access via a connected socket/SSE).
- Claim parsing for `email`, `sub`, `preferred_username`: wildcards, quoting, case differences.
- OAuth/OIDC flows without state/nonce/PKCE, callback redirect allowlist missing, cross-domain
  secret reuse (same signing key across IdPs), token audience/issuer/client binding missing.
- Basic auth with unnormalized usernames (case, unicode, LDAP DN escaping) where a lookup would
  normalize differently.

## Attack variants to try

- Send a request with a spoofed identity header (no real auth) to an endpoint that only checks
  "header present/truthy" rather than verifying the token.
- Reuse a revoked/deleted user's JWT or session cookie on a live stream/realtime endpoint.
- Sign in (or forge a token) with a claim (`email`, `sub`) that resolves to another user due to
  unnormalized comparison.
- OAuth callback with attacker-chosen `state`/`code` or redirect with mismatched `state`.

## Local verification

- Build a minimal local lab (test client / in-process request factory) with two users.
- Unauthenticated/spoofed request should be blocked (404/401/403); with the attack variant it
  reaches the victim user's data (observed).
- Control: same request with valid user A token must behave as user A.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- Endpoint is explicitly admin-only and the attack needs admin privileges (below bar).
- The target is a flat single-user deployment with no identity model (no attacker model).
- The behavior is "intended" (e.g. a login endpoint that returns a user id by design) and not an
  identity substitution.

## Worked examples

- `authentik-1` / GHSA-85w3-whqc-8x95 (CWE-345, High 8.7): Proxy Outpost forwarded
  client-supplied `X-authentik-*` / underscore identity headers on unauthenticated
  allowlisted requests — identity decided by client headers rather than a trusted outpost
  assertion. PoC: local outpost + backend echoing headers; observed spoofed identity on the
  allowlisted path.

## Common false positives

- "Header is forwarded" without showing a downstream trust decision that consumes it (no
  impact). Prove the sink treats the header as authenticated identity.
- Opt-in/internal deployment surfaces (vllm-2 class) — not attacker-reachable by default.

## Discipline hooks

- Counterevidence: is the header stripped by a front proxy in the documented deployment? Is the
  route actually unauthenticated in released config? (pomerium-1 was rejected as unreleased.)
- Fix-verification: if a strip-list fix lands, test underscore/case variants and alternate
  header names (parser differential, card 04).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §F (OAuth/OIDC/JWT
  and session examples: wildcard `subject`, OIDC userinfo cache-key collision, signature
  verification middleware gaps).
- Dataset top CWEs: CWE-287 (6), CWE-613 (4).

- Source: `cve-hunt-tracker/patterns/cards/01-authn-session-identity.md` (adapted 2026-12-28; attribution retained).
