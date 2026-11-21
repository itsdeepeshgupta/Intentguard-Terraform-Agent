import pytest

from intentguard.ticket_source import IGState, RitmState, can_transition, parse_ig_state, ritm_state_for


def test_six_states():
    assert {s.value for s in IGState} == {"proposed", "approved", "pr_open", "verified", "blocked", "closed"}


@pytest.mark.parametrize(
    "state, expected",
    [
        (IGState.PROPOSED, RitmState.WORK_IN_PROGRESS),
        (IGState.APPROVED, RitmState.WORK_IN_PROGRESS),
        (IGState.PR_OPEN, RitmState.WORK_IN_PROGRESS),
        (IGState.VERIFIED, RitmState.WORK_IN_PROGRESS),
        (IGState.BLOCKED, RitmState.PENDING),
        (IGState.CLOSED, RitmState.CLOSED_COMPLETE),
    ],
)
def test_ritm_mapping(state, expected):
    assert ritm_state_for(state) is expected


def test_rejected_close_is_incomplete_only_for_closed():
    assert ritm_state_for(IGState.CLOSED, rejected=True) is RitmState.CLOSED_INCOMPLETE
    assert ritm_state_for(IGState.BLOCKED, rejected=True) is RitmState.PENDING


def test_ritm_values_match_servicenow_defaults():
    assert [s.value for s in RitmState] == [-5, 1, 2, 3, 4, 7]


def test_parse_ig_state():
    assert parse_ig_state(None) is None
    assert parse_ig_state("  ") is None
    assert parse_ig_state("pr_open") is IGState.PR_OPEN
    with pytest.raises(ValueError):
        parse_ig_state("approved_by_manager")


def test_first_state_must_be_proposed():
    assert can_transition(None, IGState.PROPOSED)
    assert not can_transition(None, IGState.APPROVED)


def test_happy_path_and_blocking():
    path = [IGState.PROPOSED, IGState.APPROVED, IGState.PR_OPEN, IGState.VERIFIED, IGState.CLOSED]
    for current, new in zip(path, path[1:]):
        assert can_transition(current, new)
    assert can_transition(IGState.PR_OPEN, IGState.BLOCKED)
    assert can_transition(IGState.BLOCKED, IGState.PROPOSED)  # tampered approval -> fresh approval


def test_no_skipping_verification_and_closed_is_terminal():
    assert not can_transition(IGState.PROPOSED, IGState.VERIFIED)
    assert not can_transition(IGState.APPROVED, IGState.VERIFIED)
    assert not can_transition(IGState.PR_OPEN, IGState.APPROVED)
    for state in IGState:
        assert not can_transition(IGState.CLOSED, state)
