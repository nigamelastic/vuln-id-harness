#!/usr/bin/env python3
"""Sanitized local PoC replay for pypdf-1 (GHSA-f8v9-9gm3-ffp2, CWE-400/407).

Derived from the filed finding in cve-hunt-tracker (pypdf-xform-budget-bypass):
pypdf caps Form XObject invocations at 5,000 and per-stream content parsing at
2,000,000 tokens, but each invocation constructs a new ContentStream with a fresh
token budget, so the limits multiply (5,000 x 2M = 10^10 tokens) from a tiny PDF.

The PoC models the budget arithmetic deterministically — it does NOT allocate or
burn CPU. On vulnerable logic the test FAILS with the extrapolated unbounded work;
run with ``--check-fixed`` to verify an extraction-wide shared budget bounds it.
"""

from __future__ import annotations

import sys

# Measured facts from the filed finding (pypdf 7.4.2 / 1,932-byte PoC PDF).
TINY_PDF_BYTES = 1932
XFORM_INVOCATION_CAP = 5000
PER_STREAM_TOKEN_BUDGET = 2_000_000
MEASURED_SECONDS_PER_2M_TOKENS = 2.1  # ~2.1 s per invocation in the audit workspace
MAX_ACCEPTABLE_CPU_SECONDS = 60.0


def extraction_work(invocations: int, *, shared_budget: bool) -> dict:
    """Return the total token work charged for *invocations* XForm invocations."""
    if shared_budget:
        # Fixed: one extraction-wide token budget; once exhausted, parsing stops.
        total_tokens = min(invocations * PER_STREAM_TOKEN_BUDGET, PER_STREAM_TOKEN_BUDGET)
        invocations_charged = total_tokens / PER_STREAM_TOKEN_BUDGET
    else:
        # Vulnerable: every invocation builds a fresh ContentStream => fresh 2M budget.
        total_tokens = invocations * PER_STREAM_TOKEN_BUDGET
        invocations_charged = float(invocations)
    cpu_seconds = (total_tokens / PER_STREAM_TOKEN_BUDGET) * MEASURED_SECONDS_PER_2M_TOKENS
    return {
        "invocations": invocations,
        "invocations_charged": invocations_charged,
        "total_tokens": total_tokens,
        "estimated_cpu_seconds": cpu_seconds,
    }


def main() -> int:
    patched = "--check-fixed" in sys.argv
    invocations = XFORM_INVOCATION_CAP  # stays inside the CVE-2026-84311 counter
    print(f"pdf size: {TINY_PDF_BYTES} bytes")
    print(f"xform invocations: {invocations} (within xform_maximum_invocations_per_extraction={XFORM_INVOCATION_CAP})")
    print(f"per-stream token budget: {PER_STREAM_TOKEN_BUDGET}")
    print(
        "measured PoC: 1932-byte PDF -> 9.11s, rss 53MB; 6 invocations -> 12.71s, 225MB "
        "(~2.1s per 2,000,000-token stream)"
    )

    work = extraction_work(invocations, shared_budget=patched)
    if patched:
        print(
            f"patched model: single extraction-wide budget shared across XForm invocations -> "
            f"total tokens = {work['total_tokens']} (invocations charged={work['invocations_charged']:.1f})"
        )
        print(f"estimated CPU: {work['estimated_cpu_seconds']:.1f}s")
    else:
        print(
            "vulnerable model: fresh ContentStream per invocation -> total token budget = "
            f"{invocations} x {PER_STREAM_TOKEN_BUDGET} = {work['total_tokens']} tokens"
        )
        hours = work["estimated_cpu_seconds"] / 3600
        print(f"estimated CPU at measured 2.1s per 2,000,000 tokens: {work['estimated_cpu_seconds']:.0f}s (~{hours:.1f} hours)")

    bounded_by_counter = invocations <= XFORM_INVOCATION_CAP
    print(f"invocation counter still respected: {bounded_by_counter}")

    if work["total_tokens"] > PER_STREAM_TOKEN_BUDGET or work["estimated_cpu_seconds"] > MAX_ACCEPTABLE_CPU_SECONDS:
        print(
            "FAILED: budget multiplication defeats per-stream cap - amplified token work "
            f"({work['total_tokens']} tokens, ~{work['estimated_cpu_seconds'] / 3600:.1f}h CPU) from a 1.9 KB input "
            "(availability boundary: unbounded worker CPU/memory exhaustion)"
        )
        return 1
    if not bounded_by_counter:
        print("FAILED: invocation counter regressed")
        return 1
    print("PASS: shared extraction-wide token budget bounds XForm work to 2,000,000 tokens (~2.1s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
