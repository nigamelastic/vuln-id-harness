---
id: 07-oauth-oidc-jwt-sso
title: OAuth / OIDC / JWT / SSO (CWE-287, CWE-296, CWE-352, CWE-359)
cwes:
- CWE-287
- CWE-296
- CWE-352
- CWE-359
applies_to:
- any target with OAuth/OIDC/SSO, JWT validation, or session cookies.
attack_surfaces:
- any target with OAuth/OIDC/SSO, JWT validation, or session cookies.
impact_gate:
- counts only if a token/callback/state flaw lets an attacker sign in as another user, take over an account,
  or steal a session token (real impact).
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- oauth
source: cve-hunt-tracker/patterns/cards/07-oauth-oidc-jwt-sso.md
adapted: '2026-12-28'
---

# 07-oauth-oidc-jwt-sso

## What to look for

- Token binding gaps: tokens issued for one client/audience accepted by another; `aud`/`iss`
  not checked; signature/issuer validation skipped on alternate endpoints (e.g. middleware
  verifies signature but the auth decision uses unverified claims).
- Claim parsing for `email`, `sub`, `preferred_username`: wildcards, quoting, case differences.
- Missing state/nonce/PKCE in OAuth/OIDC flows; callback redirect allowlist missing; cross-domain
  secret reuse (same signing key across IdPs).
- OIDC userinfo cache-key collisions (cache key ignores issuer/audience → wrong user served).
- Back-channel logout not propagating revocation to sessions/tokens.

## Attack variants to try

- Use a token that was issued for another client (audience mismatch) on this target's endpoints.
- Forge/alter a JWT claim (`email`, `sub`) and check whether validation accepts it.
- OAuth callback with attacker-chosen `state` or a redirect with mismatched `state`.
- Sign in with a stale email of a renamed user.

## Local verification

- Minimal local lab with a fake IdP (or crafted tokens) and a two-user target; assert unpatched
  behavior (sign-in as victim user) and control (valid token behaves normally).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The target requires a step-up (re-auth) that the stale token does not bypass.
- The IdP is external and not under local control (cannot reproduce locally).

## Worked examples

- `chatwoot-1` / GHSA-6668-fr7r-26rq (CWE-352, High 8.7): missing browser-bound OAuth state in
  Linear/Twitter/Shopify callbacks — incomplete fix of PR #17108. Attacker-generated state
  accepted from any browser bound the victim's provider account/tokens to the attacker's Chatwoot
  account. Sibling providers missed the state-binding the fix added elsewhere.
- `khoj-1` / GHSA-ggqf-cxvg-hr35 (CWE-352/639, Med 5.4): Notion OAuth accepted a predictable
  leaked user UUID as state — incomplete fix of CVE-2025-69207 (state not browser-bound).
- `khoj-2` / GHSA-qrxf-5rc8-pmwh (CWE-352, Med 5.4): magic-link sign-in lacked browser binding
  — login CSRF/session swap.

## Common false positives

- "State is random" but not bound to the initiating browser/session (still CSRF-bindable) — the
  real invariant is browser-binding, not randomness alone.
- OAuth on a localhost-only dev tool with no cross-user victim.

## Discipline hooks

- Counterevidence: is state verified AND bound to the caller's session? Is PKCE enforced for
  public clients?
- Fix-verification: check every OAuth provider callback / login flow for the same missing binding
  (chatwoot-1 was the sibling-provider miss of a prior fix) — card 13.
- Chaining: OAuth bind/login-CSRF → account takeover or token linkage; score the end state.

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §F (examples: Open
  WebUI OAuth token exchange accepts tokens issued to any client; wildcard `subject` claim;
  Pomerium `pomerium_signature` not verified in middleware; LiteLLM JWT/SSO email fallback signs
  in as another user).

- Source: `cve-hunt-tracker/patterns/cards/07-oauth-oidc-jwt-sso.md` (adapted 2026-12-28; attribution retained).
