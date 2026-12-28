---
id: 10-xss-client-sinks
title: XSS (CWE-79, CWE-1129, CWE-126)
cwes:
- CWE-1129
- CWE-126
- CWE-79
applies_to:
- any target with HTML rendering (user content sinks), uploads of HTML/SVG/JS, link/fetch-swap handlers,
  or sanitizer logic.
attack_surfaces:
- any target with HTML rendering (user content sinks), uploads of HTML/SVG/JS, link/fetch-swap handlers,
  or sanitizer logic.
impact_gate:
- counts only if attacker-controlled content executes in the app origin as script (stored XSS) with real
  impact (session theft, data exfiltration via API calls with the victim's session). Reflected XSS without
  a sink that leaks data may be below the bar.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
- parsers_files
source: cve-hunt-tracker/patterns/cards/10-xss-client-sinks.md
adapted: '2026-12-28'
---

# 10-xss-client-sinks

## What to look for

- Sink sites: `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, template-literal
  HTML sinks, sanitizer bypass (allowlisted tags/attributes that reintroduce script).
- Uploaded HTML/SVG/JS served without a document sandbox (direct navigation should be isolated;
  a link/fetch-swap that re-inserts the response into the app document discards the response's
  `Content-Security-Policy: sandbox`).
- Handlers that intercept same-origin link clicks and fetch+swap the target into the app
  document (the response CSP applies to the response document, not to re-inserted markup).
- Client-side sanitizers that preserve relative `<a href>` or `javascript:`-adjacent values
  that server-side sanitizers also preserve.

## Attack variants to try

- Upload `evil.html`/`evil.svg` with inline script; navigate directly (should be sandboxed) and
  via a link/fetch that the app swaps into its own document (should execute in app origin).
- Store an instruction/link referencing the uploaded file; one click executes the script.

## Local verification

- Minimal local lab: target with an upload endpoint and a UI that renders instructions/links;
  assert unpatched behavior (script executes in app origin, observed via browser or JS
  evaluation) and control (patched: no execution).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The upload endpoint enforces `Content-Disposition: attachment` + nosniff (no document).
- The client renders the content as text (never as HTML document).

## Worked examples

- `label-studio-3` / GHSA-8gp2-rp6f-gcp5 (CWE-79, High 8.7): stored XSS — uploaded HTML bypassed
  the upload CSP sandbox via AsyncPage page-swaps, rendering on the app origin. Incomplete fix of
  a prior sandboxing measure. Credit accepted.
- `openhands-1` / GHSA-j39f-hjjr-w3p9 (CWE-79, High 8.7): MARS web session proxy rendered
  untrusted guest HTML on the Canvas origin → same-origin XSS reading `localStorage` backend key.

## Common false positives

- **Dead end (counterevidence)**: `DIFY-CAND-1` (skill-file inline HTML) — console GET required
  `X-CSRF-Token` (top-level nav 401) and the SPA rendered the blob as text/img/pdf.js only.
  Looked like stored XSS until the serving/rendering path was proven safe. Record as dead end,
  do not re-litigate.
- Markdown rendered through a sanitizer that actually escapes the payload (verify with a live
  PoC, not by reading the library name).
- Self-XSS (only the attacker types into their own field with no victim).

## Discipline hooks

- Counterevidence: is the response served with `Content-Disposition: attachment` / `sandbox` /
  a non-HTML content-type, AND does the actual UI render path honor it? (DIFY-CAND-1.)
- Fix-verification: re-test the original payload AND try content-type sniffing, alternate upload
  endpoints, page-swap/navigation rendering (label-studio-3), and origin-shared proxy routes
  (openhands-1).
- Severity: stored + same-origin + credential/session reach = High (METHODOLOGY §4 anchors).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) XSS examples
  (upload sandbox siblings; ComfyUI stored XSS via /userdata; Open WebUI stored XSS via SVG
  upload). Dataset top CWEs: CWE-79 (11).

- Source: `cve-hunt-tracker/patterns/cards/10-xss-client-sinks.md` (adapted 2026-12-28; attribution retained).
