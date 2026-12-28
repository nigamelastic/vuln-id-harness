---
id: 13-recent-fix-bypass-mining
title: recent-fix bypass mining (method)
cwes:
- CWE-693
applies_to:
- every target (always run as part of the target's own method; also part of the second pass)
attack_surfaces:
- every target (always run as part of the target's own method; also part of the second pass)
impact_gate:
- a bypass of a recent fix is a candidate only if it has real impact (auth/authz bypass, SSRF, credential
  leak, RCE, injection, traversal, memory corruption) and passes the four gates. A pure hardening gap
  is below the bar.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- always
source: cve-hunt-tracker/patterns/cards/13-recent-fix-bypass-mining.md
adapted: '2026-12-28'
---

# 13-recent-fix-bypass-mining

## What to look for

For each recent advisory/fix in the target (public advisories, security commits, fix PRs):

1. Read the fix; state the **intended invariant** (what the code is supposed to enforce).
2. Audit sibling code and new code for the same mistake (the fix's invariant violated in a
   different place).
3. Try the classic bypass variants for that invariant (see the relevant pattern card:
   parser differentials, path encodings, IP encodings, redirects, unscoped params, state
   edges).

Classic bypass variant families: double encoding (`%252e`), mixed-case/duplicate headers,
alternate IP forms (IPv6-mapped/NAT64), redirect chains, unscoped object ids, stale session
after revocation.

## Attack variants to try

- Encoding and canonicalization variants: URL/double encoding (`%252e`), Unicode normalization, case, whitespace, null bytes, truncation.
- Alternate entry points sharing the same sink or validator (sibling routes, second provider, different lifecycle stage).
- Values just outside an allowlist / effects not on a denylist; redirect chains; header duplicates.
- Lifecycle/state edges: stale session after revocation, single-use token replay, expiry boundaries.

## Local verification

- Reproduce the invariant violation with a minimal local input; assert unpatched behavior
  (violation) and control (safe path).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The bypass only exists in unreachable code (e.g. a branch that requires a config the
  attacker cannot set).
- The behavior is a hardening improvement, not a security boundary.

## Worked examples

Highest-yield card (~10 filed incomplete fixes, several credit-accepted):
- `jupyterhub-1` GHSA-9fxc-85w6-756f: HTAB (`\t`) bypass of the CVE-2026-33709 open-redirect
  fix — same validator, adjacent control-char variant.
- `comfyui-1` GHSA-fv5w-wpwg-gfw5: `filename_prefix` path escape in dataset savers — incomplete
  fix of CVE-2026-92816; the fix patched one saver, a sibling saver class missed it.
- `bentoml-1` GHSA-5pc4-6jqw-8mr5 (docker.env path, incomplete fix of CVE-2026-24123) and
  `bentoml-3` GHSA-c6wx-p293-vx2v (escaping symlink dereferenced at export/containerize,
  incomplete fix of CVE-2026-40610 — different lifecycle stage).
- `khoj-1` GHSA-ggqf-cxvg-hr35: Notion OAuth predictable UUID state — incomplete fix of
  CVE-2025-69207 (state not browser-bound).
- `chatwoot-1` GHSA-6668-fr7r-26rq: missing browser-bound OAuth state in
  Linear/Twitter/Shopify callbacks — incomplete fix of PR #17108 (sibling providers).
- `label-studio-3` GHSA-8gp2-rp6f-gcp5: uploaded HTML bypassed upload CSP sandbox via
  AsyncPage page-swaps — incomplete sandboxing fix.
- `pypdf-4` GHSA-9899-9f4v-h8j6 (oversized /Decode array, incomplete fix of #3651) and
  `pypdf-5` GHSA-429r-48q4-mh3f (object-stream member-parse product, incomplete fix of
  CVE-2026-41168) — same subsystem, adjacent malformed-PDF shape.
- `pomerium-1` GHSA-8cc4-cr9x-pjh3: exact redirect-string prefix bypass — fix landed internally
  (ENG-4805) but was unreleased; reported anyway (note: was later rejected as unreleased).

## Common false positives

- "Looks related to an old CVE" but the invariant actually holds on the fixed code — you must
  re-run the original PoC shape and show the bypass still works (METHODOLOGY §2a).
- A hardening gap with no attacker-controlled trigger (defense-in-depth, not a vuln).
- The fix is complete and your "bypass" uses a different, already-blocked path.

## Discipline hooks

- Counterevidence: is the fix root-cause (pattern eliminated) or surface (one field/route)? Read
  the diff; state the invariant the fix *actually* enforces.
- Fix-verification (MANDATORY): reproduce the original, re-run your bypass on fixed code, then
  try adjacent variants (encoding/case/alt entry point/allow-deny boundary). Record in §5.
- This card feeds every other card: once you find a bypass, classify it with cards 01-12 and run
  the full candidate pipeline.

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) methodology; see also
  [`../../HIGH-VALUE-TARGETS.md`](../../tracking/HIGH-VALUE-TARGETS.md) "Highest-ROI playbook".

- Source: `cve-hunt-tracker/patterns/cards/13-recent-fix-bypass-mining.md` (adapted 2026-12-28; attribution retained).
