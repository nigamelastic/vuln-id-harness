"""Candidate state machine (METHODOLOGY.md §3)."""

from __future__ import annotations

from .errors import StateTransitionError
from .schemas import Status

STATES: tuple[str, ...] = (
    "LEAD",
    "TRIAGED",
    "REPRODUCED",
    "FIX-TESTED",
    "GATED",
    "FINDING",
    "DROP",
    "QUEUE",
    "NEAR-MISS",
    "DUPLICATE",
    "KNOWN",
)

TERMINAL_STATES: frozenset[str] = frozenset({"FINDING", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"})

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "LEAD": frozenset({"TRIAGED", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}),
    "TRIAGED": frozenset({"REPRODUCED", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}),
    "REPRODUCED": frozenset({"FIX-TESTED", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}),
    "FIX-TESTED": frozenset({"GATED", "DROP", "QUEUE", "NEAR-MISS", "DUPLICATE", "KNOWN"}),
    "GATED": frozenset({"FINDING", "DROP", "QUEUE"}),
    "FINDING": frozenset(),
    "DROP": frozenset(),
    "QUEUE": frozenset(),
    "NEAR-MISS": frozenset(),
    "DUPLICATE": frozenset(),
    "KNOWN": frozenset(),
}


def is_legal_transition(src: str, dst: str) -> bool:
    if src not in ALLOWED_TRANSITIONS or dst not in STATES:
        return False
    return dst in ALLOWED_TRANSITIONS[src]


def assert_transition(src: str, dst: str) -> None:
    if not is_legal_transition(src, dst):
        allowed = sorted(ALLOWED_TRANSITIONS.get(src, frozenset())) or ["<terminal>"]
        raise StateTransitionError(
            f"illegal state transition {src} -> {dst} (allowed from {src}: {', '.join(allowed)})"
        )


def next_states(src: str) -> list[str]:
    return sorted(ALLOWED_TRANSITIONS.get(src, frozenset()))


# Requirement descriptions used by workflow checks and error messages.
PREREQUISITES: dict[str, str] = {
    "TRIAGED": "a concrete hypothesis (Summary) and a named sink (component file:line)",
    "REPRODUCED": "captured PoC observed-output and a PoC path (run `vidh verify run`)",
    "FIX-TESTED": "a proposed patch path and a regression-test result",
    "GATED": "counterevidence + verifier verdict + CVSS calibration + novelty record + all four gate verdicts",
    "FINDING": "all four gates PASS, confidence High/Medium, CVSS, PoC, patch + regression evidence",
}


def normalize_status(value: str) -> Status:
    up = value.strip().upper()
    if up not in STATES:
        raise StateTransitionError(f"unknown candidate state {value!r}")
    return up  # type: ignore[return-value]
