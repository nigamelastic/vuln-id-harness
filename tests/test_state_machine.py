import pytest

from vidh.errors import StateTransitionError
from vidh.state_machine import (
    ALLOWED_TRANSITIONS,
    STATES,
    TERMINAL_STATES,
    assert_transition,
    is_legal_transition,
    next_states,
)


@pytest.mark.parametrize(
    "src,dst",
    [
        ("LEAD", "TRIAGED"),
        ("TRIAGED", "REPRODUCED"),
        ("REPRODUCED", "FIX-TESTED"),
        ("FIX-TESTED", "GATED"),
        ("GATED", "FINDING"),
        ("GATED", "DROP"),
        ("GATED", "QUEUE"),
        ("LEAD", "NEAR-MISS"),
        ("TRIAGED", "NEAR-MISS"),
        ("REPRODUCED", "DUPLICATE"),
        ("FIX-TESTED", "KNOWN"),
    ],
)
def test_legal_transitions(src, dst):
    assert is_legal_transition(src, dst)
    assert_transition(src, dst)


@pytest.mark.parametrize(
    "src,dst",
    [
        ("LEAD", "REPRODUCED"),
        ("LEAD", "FIX-TESTED"),
        ("LEAD", "GATED"),
        ("LEAD", "FINDING"),
        ("TRIAGED", "FIX-TESTED"),
        ("TRIAGED", "GATED"),
        ("TRIAGED", "FINDING"),
        ("REPRODUCED", "GATED"),
        ("REPRODUCED", "FINDING"),
        ("FIX-TESTED", "FINDING"),
        ("FINDING", "LEAD"),
        ("DROP", "TRIAGED"),
        ("QUEUE", "FINDING"),
        ("NEAR-MISS", "TRIAGED"),
        ("DUPLICATE", "FINDING"),
        ("UNKNOWN", "TRIAGED"),
        ("LEAD", "BOGUS"),
    ],
)
def test_illegal_transitions(src, dst):
    assert not is_legal_transition(src, dst)
    with pytest.raises(StateTransitionError):
        assert_transition(src, dst)


def test_terminal_states_have_no_outgoing_transitions():
    for st in TERMINAL_STATES:
        assert ALLOWED_TRANSITIONS[st] == frozenset()
        assert next_states(st) == []
    assert set(STATES) == set(ALLOWED_TRANSITIONS)
