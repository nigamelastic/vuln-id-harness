#!/usr/bin/env python3
"""Demo stub agent for trying the vidh pipeline without a real LLM.

Reads a vidh role brief on stdin and prints a canned structured result block,
exactly like a host coding-agent CLI would:

    uv run vidh agent pipeline acme/widget \
      --backend-cmd "python examples/stub-agent.py" --verify

Sweep role: returns one TRIAGED-able candidate (fetch_url SSRF) + one LEAD candidate,
with card outcomes. Verifier role: extracts the finding id from the brief's
"Finding under review" section and returns a `confirmed` verdict.

Other roles: prints an explanatory line with no result block (ingestion would fail),
so you don't accidentally ingest demo data as chain/report output.

This is a demo artifact only. It does not inspect any target code and must not be
used as a real backend for findings you intend to file.
"""

from __future__ import annotations

import json
import re
import sys


def _emit(obj: dict) -> None:
    print("```json vidh-result")
    print(json.dumps(obj, indent=2))
    print("```")


def main() -> int:
    brief = sys.stdin.read()
    first_line = brief.splitlines()[0] if brief.splitlines() else ""

    if first_line.startswith("# poc-verifier brief"):
        m = re.search(r"Finding file: `findings/(FIND-[A-Za-z0-9._-]+)\.md`", brief)
        if not m:
            m = re.search(r"id: (FIND-[A-Za-z0-9._-]+)", brief)
        fid = m.group(1) if m else "FIND-unknown-001"
        print("stub verifier: re-running the local PoC from a fresh context ...")
        _emit(
            {
                "kind": "verifier",
                "finding_id": fid,
                "verdict": "confirmed",
                "reproduces": True,
                "control_safe": True,
                "notes": f"Stub verifier independently reproduced {fid} via its local lab PoC; safe-path control stayed safe.",  # noqa: E501
            }
        )
        return 0

    if first_line.startswith("# sweep brief"):
        print("stub sweep: scanning fetch_url and archive surfaces ...")
        _emit(
            {
                "kind": "sweep",
                "hypotheses": [
                    {
                        "id": "H-01",
                        "title": "SSRF via user-controlled fetch_url",
                        "source": "card-03",
                        "status": "open",
                        "notes": "Demo stub hypothesis.",
                    }
                ],
                "candidates": [
                    {
                        "ref": "C1",
                        "title": "fetch_url skips the SSRF guard (demo)",
                        "class": "CWE-918 SSRF",
                        "component": "src/fetch.py:42",
                        "source": "card-03",
                        "summary": (
                            "Demo candidate: fetch_url accepts a user URL and calls the plain HTTP "
                            "client without the SSRF guard applied on the sibling path."
                        ),
                        "preconditions": "low-priv authenticated user, default config",
                        "root_cause": "Guard applied only on the sibling handler; fetch_url uses the plain client.",
                        "attacker_gain": "SSRF to internal metadata endpoints",
                        "bypass": False,
                    },
                    {
                        "ref": "C2",
                        "title": "Untriaged demo lead (archive extraction)",
                        "class": "CWE-22 Path Traversal",
                        "component": "src/archive.py:10",
                        "source": "card-05",
                    },
                ],
                "card_outcomes": [
                    {
                        "card": "03-ssrf-egress-redirects",
                        "result": "PASS",
                        "surfaces": ["fetch_url"],
                        "variants": ["redirect", "private-IP literal"],
                        "candidate_refs": ["C1"],
                    },
                    {"card": "05-file-path-archive-upload", "result": "FAIL", "surfaces": ["extract()"]},
                ],
                "notes": "Canned demo sweep output from examples/stub-agent.py — not a real audit.",
            }
        )
        return 0

    print(
        "stub-agent: demo stub only implements sweep/poc-verifier roles; "
        f"no structured result emitted for brief starting {first_line!r}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
