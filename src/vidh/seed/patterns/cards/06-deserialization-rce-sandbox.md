---
id: 06-deserialization-rce-sandbox
title: deserialization / RCE / sandbox escape (CWE-94, CWE-502, CWE-78, CWE-1336)
cwes:
- CWE-1336
- CWE-502
- CWE-78
- CWE-94
applies_to:
- any target with Python (pickle/yaml/eval/exec), JS (require of user files), ML (torch/pickle), or sandboxed
  code execution (custom_code, MCP stdio, subprocess with config-derived args).
attack_surfaces:
- any target with Python (pickle/yaml/eval/exec), JS (require of user files), ML (torch/pickle), or sandboxed
  code execution (custom_code, MCP stdio, subprocess with config-derived args).
impact_gate:
- counts only if deserialization or user-code execution allows arbitrary code execution in the target's
  environment (RCE) or sandbox escape with real impact.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- parsers_files
source: cve-hunt-tracker/patterns/cards/06-deserialization-rce-sandbox.md
adapted: '2026-12-28'
---

# 06-deserialization-rce-sandbox

## What to look for

- Deserialization sinks with unsafe defaults: `pickle.loads`, `torch.load(..., weights_only=False)`
  / `map_location` fallbacks, `yaml.load` without SafeLoader, Parquet/Arrow extension type
  deserialization, `eval`/`exec`/`new Function` with user-controlled input.
- Sandbox escape: user-supplied code executed through a sandbox that still reaches the host
  (filesystem, subprocess, network).
- Config-derived subprocess commands (shell=True / list with unquoted config values).
- Model/data loaders that default to unsafe deserialization for user-supplied files.

## Attack variants to try

- Load a malicious pickle/binary (local file you create) through the target API.
- Call `eval`/`exec` with user-controlled input that executes a local command.
- Invoke the "custom code"/sandbox feature with a payload that escapes (e.g. writes a file or
  spawns a process).

## Local verification

- Minimal local PoC: craft the malicious input, run through the target's own API/loader; record
  observed command execution/file write. Patched run: input rejected or safe loader used.

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The target documents the unsafe behavior as a feature (e.g. "trusted uploads only") and the
  attacker cannot supply the malicious input.
- The input is attacker-controlled only through a path the target restricts.

## Worked examples

- `sglang-2` / GHSA-4h34-5pgw-wqp4 (CWE-502, Critical 9.8): Magi2 checkpoint loader fell back to
  `torch.load(weights_only=False)` → malicious checkpoint pickle RCE. PoC: crafted checkpoint
  triggers code execution on load. Highest-severity filed finding.

## Common false positives

- "Uses pickle/yaml" in a code path only reachable with local admin / model-author trust that the
  project explicitly documents as trusted (threat-model mismatch) — but model-loading endpoints
  that accept untrusted remote artifacts *are* in scope (sglang-2).
- Gadget exists but no attacker-controlled bytes reach the sink.

## Discipline hooks

- Counterevidence: is `weights_only=True` / safe loader enforced on this exact code path? Is the
  artifact source authenticated/trusted by design?
- Fix-verification: alternate loader/format/entry point that reaches the same deserializer; a
  fallback path that drops the safe flag (sglang-2 was a fallback).
- Severity: RCE from an unauthenticated or low-priv remote trigger anchors Critical/High (see
  METHODOLOGY §4).

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §E (examples:
  Ray `read_numpy` with `allow_pickle=True`, `ray.data.read_webdataset` pickle decoder, LiteLLM
  `custom_code` guardrail sandbox escape, authenticated command execution via MCP stdio).

- Source: `cve-hunt-tracker/patterns/cards/06-deserialization-rce-sandbox.md` (adapted 2026-12-28; attribution retained).
