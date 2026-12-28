---
id: 03-ssrf-egress-redirects
title: SSRF / egress validation (CWE-918)
cwes:
- CWE-918
applies_to:
- any target with URL-taking features (webhooks, remote import, image/audio fetch, model/provider base
  URL, OAuth/MCP discovery, web loader, archive fetch, avatar/icon, any URL parameter that is fetched
  server-side).
attack_surfaces:
- any target with URL-taking features (webhooks, remote import, image/audio fetch, model/provider base
  URL, OAuth/MCP discovery, web loader, archive fetch, avatar/icon, any URL parameter that is fetched
  server-side).
impact_gate:
- counts only if the server can reach an internal host (loopback, private, link-local, cloud metadata
  169.254.169.254) or the fetched data/credentials leak to the attacker. SSRF to a public host is not
  a finding unless the data is sensitive.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- url_fetch
- mcp_agent
source: cve-hunt-tracker/patterns/cards/03-ssrf-egress-redirects.md
adapted: '2026-12-28'
---

# 03-ssrf-egress-redirects

## What to look for

- Every URL-taking sink; check whether the target resolves to a private/link-local address.
- Bypass of a private-IP deny via redirects (302/307/Location to an internal URL), DNS
  rebinding (public DNS name resolving to 127.0.0.1 between check and fetch), IPv6 forms
  (`::ffff:127.0.0.1`, `64:ff9b::/96` NAT64, IPv4-mapped addresses), octal/hex/decimal IP
  encodings, DNS CNAME to an internal host, userinfo tricks, scheme confusion.
- Second-order fetches: redirect target, sub-resources, MCP/OAuth discovery documents, archive
  member URLs fetched during extraction/processing.
- Misconfiguration of the "allow private IPs" flag (e.g. `SSRF_ALLOW_PRIVATE_IP_ADDRESS=1`
  style opts) combined with an unauthenticated caller.

## Attack variants to try

- Send a URL that the deny-list check passes but the fetch reaches 127.0.0.1 (local echo service).
- Use a public-looking hostname that resolves to an internal IP (DNS rebinding) or use an IPv6
  form of the loopback.
- Follow a redirect chain to an internal URL.
- Put an internal URL in a discovery document (OAuth metadata, MCP server list) that an
  unauthenticated client can read.

## Local verification

- Start a local echo service on 127.0.0.1 that returns its request details; assert the target
  fetches it only with the exploit variant, not with the control.
- For DNS rebinding, use a local DNS/proxy setup or /etc/hosts override.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The endpoint requires admin/auth and the target host is not network-reachable from the
  attacker's context.
- The URL fetch is explicitly opt-in by an admin-configured resource (admin-initiated fetch is
  not attacker-controlled).
- The target intentionally allows private IPs (documented feature) and no credential/data is
  exposed.

## Worked examples

- `ragflow-1` / GHSA-8jjx-7959-p6jq (CWE-918/88, High 7.7): ExeSQL DSN-field injection bypassed
  `ValidateDBHost` — the guard parsed/validated the host but the driver consumed a crafted DSN
  field (parser/consumer mismatch, card 04 overlap). Deterministic local PoC.
- `ragflow-2` / GHSA-5ppm-68pm-5jvw (CWE-918, Med 6.4): ScoredSwitch canvas-supplied `base_url`
  fetched via a plain HTTP client that skipped the SSRF guard applied elsewhere (sibling-sink
  gap).
- `localai-1` / GHSA-49rh-rh8h-7rw6 (CWE-918, High 7.7): collection source URL fetched with
  response exfiltration via entries API (SSRF + read-back).
- `gradio-2` / GHSA-c5c9-xmf9-vv6m (CWE-918, High 7.5): `load_chat` URL fetch followed
  redirects / skipped the guard used by other fetch paths (sibling-sink + redirect). Credit
  accepted.
- `bentoml-2` / GHSA-f3c5-mv84-8j5h (CWE-918/200, High 8.2): `models[].metadata.endpoint` in a
  Bento archive fetched + HF token exfil (SSRF → secret exfil chain). Credit accepted.
- `lobehub-3` / GHSA-q8c7-gjxq-hrhf (CWE-918, Med 6.3): link-local/cloud-metadata reachable when
  `SSRF_ALLOW_PRIVATE_IP_ADDRESS=1` (config-gated — score with the default in mind).

## Common false positives

- **Opt-in / internal-only surface**: vllm-2 (ZMQ consumer) rejected — not attacker-reachable by
  default. A fetch only triggered by an admin-configured backend is not SSRF.
- "Can hit localhost" on a single-tenant desktop app where the caller already is the local user
  (no privilege boundary crossed).
- DNS-rebinding claims without demonstrating the check-then-fetch window in the actual client.

## Discipline hooks

- Counterevidence: is there a global egress proxy / network policy in the documented deployment?
  Is the flag default-off? (lobehub-3 scored as config-gated.)
- Fix-verification: redirect-following, IPv6-mapped, DNS rebinding, alternate scheme, and the
  *sibling* code path that takes a URL but didn't get the guard (ragflow-2/gradio-2 pattern).
- Chaining: SSRF alone is Medium/High by reachability; SSRF + credential exfil (bentoml-2) or
  SSRF + response read-back (localai-1) raises impact — score the end state (§3).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §C (16 unique
  advisories; examples: NAT64-encoded URLs, DNS rebinding in the Playwright web loader, unauth
  SSRF in Dify remote-files upload).

- Source: `cve-hunt-tracker/patterns/cards/03-ssrf-egress-redirects.md` (adapted 2026-12-28; attribution retained).
