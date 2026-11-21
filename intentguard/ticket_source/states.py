"""IntentGuard's six states and their mapping to ServiceNow RITM (sc_req_item) states.

`u_ig_state` is the source of truth. The RITM `state` is only a coarse display mapping, so
`state_from_ritm` is deliberately not provided.
"""

from __future__ import annotations

from enum import Enum


class IGState(str, Enum):
    PROPOSED = "proposed"  # intent written; waiting for the approver
    APPROVED = "approved"  # a valid approval record exists
    PR_OPEN = "pr_open"  # the agent opened a pull request
    VERIFIED = "verified"  # IntentGuard passed; the reviewer may merge
    BLOCKED = "blocked"  # a check failed; the reason is in a work note
    CLOSED = "closed"  # done (or rejected); terminal


class RitmState(int, Enum):
    """Default sc_req_item.state choice values. `bootstrap.py --check` verifies them against the instance."""

    PENDING = -5
    OPEN = 1
    WORK_IN_PROGRESS = 2
    CLOSED_COMPLETE = 3
    CLOSED_INCOMPLETE = 4
    CLOSED_SKIPPED = 7


_RITM_FOR_STATE = {
    IGState.PROPOSED: RitmState.WORK_IN_PROGRESS,
    IGState.APPROVED: RitmState.WORK_IN_PROGRESS,
    IGState.PR_OPEN: RitmState.WORK_IN_PROGRESS,
    IGState.VERIFIED: RitmState.WORK_IN_PROGRESS,
    IGState.BLOCKED: RitmState.PENDING,
    IGState.CLOSED: RitmState.CLOSED_COMPLETE,
}

# Allowed moves. None is "no state yet". A tampered approval returns to PROPOSED for a fresh approval.
_TRANSITIONS: dict[IGState | None, frozenset[IGState]] = {
    None: frozenset({IGState.PROPOSED}),
    IGState.PROPOSED: frozenset({IGState.APPROVED, IGState.BLOCKED, IGState.CLOSED}),
    IGState.APPROVED: frozenset({IGState.PR_OPEN, IGState.BLOCKED, IGState.CLOSED}),
    IGState.PR_OPEN: frozenset({IGState.VERIFIED, IGState.BLOCKED, IGState.CLOSED}),
    IGState.VERIFIED: frozenset({IGState.BLOCKED, IGState.CLOSED}),
    IGState.BLOCKED: frozenset({IGState.PROPOSED, IGState.PR_OPEN, IGState.CLOSED}),
    IGState.CLOSED: frozenset(),
}


def ritm_state_for(state: IGState, *, rejected: bool = False) -> RitmState:
    """The RITM state shown for an IntentGuard state. `rejected` only matters for CLOSED."""
    if state is IGState.CLOSED and rejected:
        return RitmState.CLOSED_INCOMPLETE
    return _RITM_FOR_STATE[state]


def parse_ig_state(raw: str | None) -> IGState | None:
    """The value of `u_ig_state`: empty means no state yet; an unknown value raises ValueError."""
    if raw is None or not raw.strip():
        return None
    return IGState(raw.strip())


def can_transition(current: IGState | None, new: IGState) -> bool:
    return new in _TRANSITIONS[current]
