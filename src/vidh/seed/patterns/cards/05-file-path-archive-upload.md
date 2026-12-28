---
id: 05-file-path-archive-upload
title: file / path / archive handling (CWE-22, CWE-36, CWE-434, CWE-73, CWE-1350)
cwes:
- CWE-1350
- CWE-22
- CWE-36
- CWE-434
- CWE-73
applies_to:
- any target with file APIs, uploads, downloads, previews, archive extraction, or storage serving.
attack_surfaces:
- any target with file APIs, uploads, downloads, previews, archive extraction, or storage serving.
impact_gate:
- counts only if the target can read/write files outside its expected directories (path traversal), extract
  archives that write outside the target dir (zip slip, symlink following), serve uploaded HTML/SVG without
  a document sandbox, or expose another tenant's file via an unscoped `file_id`.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- url_fetch
- parsers_files
source: cve-hunt-tracker/patterns/cards/05-file-path-archive-upload.md
adapted: '2026-12-28'
---

# 05-file-path-archive-upload

## What to look for

- Path params used without containment: `..`, absolute paths, Windows separators (`\\`,
  drive letters), symlink following in storage reads.
- Archive extraction (zip/tar/gzip/bzip2/zstd) without member path sanitization (zip slip:
  `../` entries), without symlink rejection.
- Upload serving: `Content-Type: text/html` without a sandbox/no-sniff CSP; link/fetch-swap
  handlers that ignore a response's `Content-Security-Policy: sandbox` header (the response
  sandbox does not apply to markup re-inserted into the app document).
- Download/preview endpoints that render user-controlled content (HTML/SVG) in the app origin.

## Attack variants to try

- Upload a file with a traversal name (e.g. `../../etc/passwd`) or a path parameter with `..`.
- Extract an archive containing `../evil.sh` or a symlink pointing outside the target dir.
- Upload `evil.html`/`evil.svg`, then navigate to it directly (should be sandboxed) and via a
  link/fetch that the app swaps into its own document.

## Local verification

- Minimal local lab: target with a storage dir and an upload endpoint; assert unpatched
  behavior (file outside expected dir readable/writable, archive writes outside, upload
  executes in app origin via swap).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The file name is constrained by the UI (e.g. only pre-approved file types are accepted) and
  no traversal was possible.
- Uploads are served with `Content-Disposition: attachment` and a nosniff header (safe).

## Worked examples

- `bentoml-1` / GHSA-5pc4-6jqw-8mr5 (CWE-22, High 7.4): arbitrary host file read via
  `docker.env` path in bentofile/bento.yaml — incomplete fix of CVE-2026-24123 (file path not
  constrained to the build context).
- `bentoml-3` / GHSA-c6wx-p293-vx2v (CWE-59, Med 6.5): escaping symlinks dereferenced at
  export/containerize — incomplete fix of CVE-2026-40610 (check at one lifecycle stage, deref at
  another).
- `comfyui-1` / GHSA-fv5w-wpwg-gfw5 (CWE-22, Med 5.5): `filename_prefix` in dataset savers wrote
  outside `output/` — incomplete fix of CVE-2026-92816 (a different saver class missed the
  containment check).
- `label-studio-3` GHSA-8gp2-rp6f-gcp5 (stored XSS via uploaded HTML rendered on origin) — file
  serving/sandbox bypass.

## Common false positives

- Path traversal only reachable by an admin who already controls the server filesystem (no
  privilege boundary). State the threat model.
- "Upload of dangerous type" with no serving path that renders it in a victim context.

## Discipline hooks

- Counterevidence: is the path canonicalized and jail-checked before use? Is the write confined
  to an operator-controlled directory by design?
- Fix-verification: alternate archive members (symlink, hardlink, `..`, absolute), alternate
  lifecycle stage (build vs export vs serve), alternate sibling class/handler (comfyui-1).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §D (examples:
  LiteLLM arbitrary file write via path traversal in Skills archive extraction; Open WebUI
  terminal proxy via `..` segments; Gradio absolute path traversal on Windows; LiteLLM
  cross-tenant file preview via unscoped `file_id`).

- Source: `cve-hunt-tracker/patterns/cards/05-file-path-archive-upload.md` (adapted 2026-12-28; attribution retained).
