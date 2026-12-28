---
id: 09-secrets-info-exposure
title: secrets exposure (CWE-200, CWE-201, CWE-211, CWE-532)
cwes:
- CWE-200
- CWE-201
- CWE-211
- CWE-532
applies_to:
- any target that stores/returns tokens, keys, credentials, or other secrets, and has debug endpoints,
  response headers, logs, or API echo paths.
attack_surfaces:
- any target that stores/returns tokens, keys, credentials, or other secrets, and has debug endpoints,
  response headers, logs, or API echo paths.
impact_gate:
- counts only if an attacker can read back a secret they should not see (read-back of stored credentials,
  debug endpoint without auth, logs with secrets, cross-tenant cache keys). A secret echoed back to its
  owner is not a finding.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
source: cve-hunt-tracker/patterns/cards/09-secrets-info-exposure.md
adapted: '2026-12-28'
---

# 09-secrets-info-exposure

## What to look for

- API serializers/echo paths that return stored secret fields (passwords, API keys,
  `task_data_password`, Authorization headers, tokens) in create/detail/list responses.
- Debug endpoints (`/debug`, `/_debug`, admin-only debug views) that dump config/env/secrets
  without role/tenant scoping.
- Response headers leaking secrets (server header, debug headers) or logs (trace, spend,
  audit) that store tokens/keys/ciphertexts.
- Cross-tenant cache keys built from unsanitized user-controlled identifiers (cache poisoning
  leading to secret read across tenants).
- Endpoints that reveal whether a secret exists vs its value (differential existence oracle).

## Attack variants to try

- Authenticated user with view-only access calls the API endpoint that lists stored webhook
  headers / project task-data credentials; unpatched the secret is returned in plaintext.
- Non-admin calls a debug endpoint; unpatched it dumps env vars/secrets.
- Log output (stdout/stderr captured by a collector) contains a secret from a request.

## Local verification

- Minimal local lab: target with a "view-only" user; unauthenticated/debug request should be
  blocked; with the attack variant the secret is returned (observed).
- Control: same request with the owner's credentials behaves as the owner.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The secret is returned only to its owner (legitimate use).
- The target has no identity model / is a single-user demo deployment.

## Worked examples

- `label-studio-1` / GHSA-64rx-jqvf-c955 (CWE-200/522, Med 6.5): stored project
  `task_data_password` returned by project API + webhook payloads — write-only secret readable
  back. Credit accepted; tested patch (`patches/label-studio-webhook-headers-write-only.patch`).
- `label-studio-2` / GHSA-4gfr-37jh-9v94 (CWE-200/522, Med 6.5): webhook `headers` integration
  secrets readable back via webhook API. Credit accepted; tested patch.

## Common false positives

- Secret value only returned to the same admin role that set it, over an authenticated channel,
  with no lower-privilege reader (document the role model before claiming exposure).
- Redacted/masked values (`****`) mistaken for plaintext disclosure.

## Discipline hooks

- Counterevidence: who can call the read endpoint, and is that role already entitled to the
  secret? (Label Studio's single-org model means viewer-vs-admin matters; cross-org does not.)
- Fix-verification: after a redaction fix, confirm the secret is absent from list/get/export/
  webhook/test-delivery AND that the write path still accepts updates (no accidental wipe).
  Test the exact serializer paths (label-studio-1/-2 were serializer read-back).
- Severity: score by what the secret unlocks (cloud creds / provider tokens > internal IDs).

## References

- Label Studio-1: stored `task_data_password` returned by API + webhook payloads.
- Label Studio-2: webhook `headers` secret read-back via API.
- Dataset top CWEs: CWE-200 (9), CWE-211 (6), CWE-532 (4).

- Source: `cve-hunt-tracker/patterns/cards/09-secrets-info-exposure.md` (adapted 2026-12-28; attribution retained).
