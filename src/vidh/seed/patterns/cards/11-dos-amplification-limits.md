---
id: 11-dos-amplification-limits
title: resource exhaustion / DoS (CWE-400, CWE-113)
cwes:
- CWE-113
- CWE-400
applies_to:
- any target with decompression, parsing, loops over attacker input, or unauthenticated endpoints doing
  network I/O.
attack_surfaces:
- any target with decompression, parsing, loops over attacker input, or unauthenticated endpoints doing
  network I/O.
impact_gate:
- counts only if the target can be killed by a small input (unbounded memory allocation / OOM of a worker)
  or a request-controlled availability boundary is crossed with strong amplification. Performance-only,
  CPU-only, or bounded-amplification issues are **not** findings.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- url_fetch
- parsers_files
source: cve-hunt-tracker/patterns/cards/11-dos-amplification-limits.md
adapted: '2026-12-28'
---

# 11-dos-amplification-limits

## What to look for

- Unbounded allocation from attacker input: decompression bombs (zip/gzip/zstd/brotli),
  huge declared counts/lengths (e.g. `/W` width range expansion, download-part expansion from
  a Content-Length), repeated iteration over unbounded input.
- Regex denial of service (ReDoS) with attacker-controlled input.
- Unbounded loops over attacker-controlled data (e.g. nested chat variable recursion breaking
  model lists).
- Unauthenticated endpoints that do network I/O with attacker-controlled URLs/timeouts (can
  stall the instance).

## Attack variants to try

- Send a small zip/gzip/zstd bomb; measure memory growth.
- Send a small input that drives an unbounded loop/expansion (e.g. many members/entries from
  one byte).

## Local verification

- Minimal local lab (in-process or local service) with memory/time measurement; assert
  unpatched behavior (OOM/kill under a tiny input) and control (patched: limit enforced).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The issue is CPU-only or bounded amplification (documented as performance issue by the
  maintainer).
- The input is attacker-controlled only through a path the target restricts.

## Worked examples

- `qdrant-1` / GHSA-ggf3-4fpm-3p92 (CWE-770, Med 6.5 / High 7.5 unauth): `with_prefetch_scores`
  triggered quadratic prefetch-result allocation — read-only API key, unbounded memory growth from
  a small request (real amplification).
- `ollama-1` / GHSA-6fmc-jphq-v6gh (CWE-770, High 7.5): unbounded download-part expansion from a
  registry-supplied `Content-Length` — unauthenticated `/api/pull` drove memory exhaustion.
- `vllm-1` / GHSA-7pfm-h64f-g624 (CWE-20, Med 6.5): malformed `ec_transfer_params.ec_items`
  crashed EngineCore (availability impact, accepted/draft).
- `pypdf-1/2/4/5` (CWE-400/770/789): unbounded/under-bounded memory or quadratic-but-amplified
  parsing from a crafted PDF — filed where amplification was real. `pypdf-3` closed as duplicate.
- `pdfminer-1/2` (CWE-770): amplified expansion from crafted PDF structures.

## Common false positives

- **Performance-only / quadratic-but-bounded CPU** — DROPPED. pdfminer-3/-4 and the xml2js-1
  pattern were explicitly treated as non-security performance issues (maintainer position:
  "pure performance issue ... tempted to close as invalid"). Do not file CPU-time or
  "inefficient algorithm" findings.
- A limit that exists but is merely large — show the concrete amplification factor and that a
  worker/host is actually exhausted.
- Requires an already-privileged local user who can just `kill` the process.

## Discipline hooks

- Counterevidence: is there a size/count/time cap elsewhere (reverse proxy, framework body limit,
  allocator ceiling)? Does the process OOM-isolate (one worker) vs take down the host?
- Fix-verification: confirm the cap bounds the *attacker-controlled dimension* (qdrant: prefetch
  slot count; ollama: part expansion), not a proxy metric; re-test with the original PoC.
- Severity: unauth remote + tiny input + reliable worker OOM = High; auth-required/read-only key
  or weaker amplification = Medium. Never inflate CPU-only to High.

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §H (examples:
  Open WebUI wildcards in custom SQLite `LIKE`, zip renamed `.xls` exhausts memory, Pomerium
  unbounded zstd decompression in HPKE callback). Dataset top CWEs: CWE-400 (10), CWE-1333 (6).

- Source: `cve-hunt-tracker/patterns/cards/11-dos-amplification-limits.md` (adapted 2026-12-28; attribution retained).
