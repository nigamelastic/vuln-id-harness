---
id: 04-parser-canonicalization
title: parser differentials (CWE-178, CWE-190, CWE-200, CWE-290, CWE-348, CWE-436)
cwes:
- CWE-178
- CWE-190
- CWE-200
- CWE-290
- CWE-348
- CWE-436
applies_to:
- any target that parses HTTP headers, URLs, paths, emails, or file names.
attack_surfaces:
- any target that parses HTTP headers, URLs, paths, emails, or file names.
impact_gate:
- counts only if a canonicalization mismatch causes an authorization bypass, path traversal, local file
  inclusion, credential leak, or rate-limit bypass with real impact.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
- url_fetch
- parsers_files
source: cve-hunt-tracker/patterns/cards/04-parser-canonicalization.md
adapted: '2026-12-28'
---

# 04-parser-canonicalization

## What to look for

Compare the parser used for the security decision with the parser used for the sink:

- Duplicate headers (same name twice with different values), header case variants
  (`content-type` vs `Content-Type`), comma-joined values, whitespace inside values.
- Path/URL encodings: `%2e`, `%252e`, `%25252e`, overlong UTF-8, backslash, double slash,
  semicolon, null bytes; Unicode NFKC/casefold normalization; trailing dots in emails/hosts.
- Header trust: `X-Forwarded-*`, `CF-Connecting-IP`, `Host` handling vs the authz decision.
- Different handling of quoted email addresses, IP literals (IPv6 vs IPv4 forms).

## Attack variants to try

- Send a header with a different case or duplicate entries; compare which value the authz
  decision sees vs which value the request handler uses.
- Encode a path to bypass a traversal guard (e.g. `/data/%2e%2e/x`, `/data/..%2f..%2f`).
- Use `X-Forwarded-For: 1.2.3.4` to spoof a client IP for a rate limit or auth decision.

## Local verification

- Minimal local HTTP client (curl/requests) sending crafted raw headers/paths; compare the
  server's decision (auth/rate limit/path containment) with the observed behavior.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The mismatch only changes cosmetic behavior (e.g. two equivalent email addresses) with no
  security consequence.
- The target is a flat single-user deployment.

## Worked examples

- `jupyterhub-1` / GHSA-9fxc-85w6-756f (CWE-601, Med 6.1): HTAB (`\t`) in `next` bypassed the
  CVE-2026-33709 open-redirect fix in `_validate_next_url` — the validator and the redirect
  consumer parsed the control character differently (parser differential). Clean bypass PoC.
- `ragflow-1` / GHSA-8jjx-7959-p6jq (CWE-918/88): DSN-field injection — host validated, but a
  different DSN field consumed by the driver (decision parser != sink parser).
- `label-studio-3` / GHSA-8gp2-rp6f-gcp5 (CWE-79): upload path validated/sandboxed one way,
  but the AsyncPage page-swap rendered the stored HTML on the app origin (consumer ignored the
  sandbox contract).

## Common false positives

- A theoretical normalization mismatch with no reachable sink (no demonstrated impact).
- Behavior that matches the spec the project intentionally follows (document the spec).

## Discipline hooks

- Counterevidence: is there a second normalization layer before the sink?
- Fix-verification: for any parser-differential fix, try the adjacent encoding/case/control-char
  variants and alternate code paths that parse the same input (jupyterhub-1 was the HTAB variant
  of a prior fix — card 13 overlap).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §B (examples:
  LiteLLM mixed-case `Content-Type` bypassing body checks and leaking proxy credentials; Host
  header injection; Pomerium quoted email bypassing domain restriction; Dify per-IP rate limit
  bypass via spoofable `X-Forwarded-For`; Open WebUI 9x-encoded path traversal).

- Source: `cve-hunt-tracker/patterns/cards/04-parser-canonicalization.md` (adapted 2026-12-28; attribution retained).
