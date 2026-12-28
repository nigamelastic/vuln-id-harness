---
id: 12-race-toctou
title: race / TOCTOU (CWE-367, CWE-362)
cwes:
- CWE-362
- CWE-367
applies_to:
- any target with single-use tokens/grants/quotas, revocation, streams/sockets, file read-then-open, or
  time-window logic.
attack_surfaces:
- any target with single-use tokens/grants/quotas, revocation, streams/sockets, file read-then-open, or
  time-window logic.
impact_gate:
- counts only if a race yields a real authorization failure (e.g. a revoked or removed user still acting,
  a single-use token replayed, a quota consumed twice) or a state-dependent bypass with real impact.
- 'NOT: below-the-bar hardening, performance-only, unreachable/config-gated-by-default, or duplicate issues
  (see Drop / false-positive conditions)'
surface_tags:
- web_sessions
source: cve-hunt-tracker/patterns/cards/12-race-toctou.md
adapted: '2026-12-28'
---

# 12-race-toctou

## What to look for

- Check-then-act on single-use tokens/grants/quotas: validate the token, then use it later
  (async) without re-checking.
- Revocation not enforced on already-connected sessions/streams (reader removed from a chat
  still receives messages via join racing revocation).
- File read followed by open/use without re-checking the path (TOCTOU).
- Time-window boundaries: invite/quotas expiring at end-of-day UTC, midnight boundary bugs.

## Attack variants to try

- Revoke a user, then use an already-open WebSocket/SSE connection.
- Replay a single-use token after the first legitimate use.
- Consume a quota with two concurrent requests.

## Local verification

- Minimal local lab with a fake clock and two users; assert unpatched behavior (victim action
  succeeds) and control (patched: revoked user denied).

## Evidence to capture

- Observed vs expected output on the cited commit AND the latest release tag (exact commands, exit codes, assertions).
- The exact request/response, input payload, or minimal test that demonstrates the boundary crossing.
- Root-cause call path with `file:line` references (decision parser vs sink parser where relevant).
- For bypass/patch candidates: the original fix + intended invariant, PoC re-test on fixed code, adjacent bypass attempts, and regression-test results.

## Drop / false-positive conditions

- The race window is not practically reachable (documented as theoretical).
- The behavior is intended (e.g. a token that is valid until expiry by design).

## Worked examples

- No filed TOCTOU/race finding in this workspace's 56 advisories yet (class is lower-yield here),
  but it remains mandatory where tokens/grants/revocation/connect flows exist.

## Common false positives

- A theoretical race with no reliable reproduction or no security-impactful outcome (just a
  duplicated row / harmless error).
- "Two requests at once" without showing the check-then-act window or the violated invariant.

## Discipline hooks

- Counterevidence: is the operation atomic/transactional/idempotent at the DB layer? Is the
  token single-use enforced by a unique constraint?
- Fix-verification: demonstrate the race loses deterministically under the fix (unique
  constraint / compare-and-set / transaction) and that legitimate concurrent use still works.

## References

- [`../../research/ADVISORY-PATTERNS.md`](../../research/ADVISORY-PATTERNS.md) §J (examples:
  Open WebUI join racing revocation; LiteLLM onboarding invite expiry at end-of-day UTC).

- Source: `cve-hunt-tracker/patterns/cards/12-race-toctou.md` (adapted 2026-12-28; attribution retained).
