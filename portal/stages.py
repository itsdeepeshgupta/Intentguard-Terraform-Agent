"""The stage bar of a request: pure functions from facts to stage states. No Streamlit, no I/O."""

from __future__ import annotations

from dataclasses import dataclass

STAGES = ("Request", "Intent", "Approval", "Recorded", "Plan", "Check", "Pull request", "Merged")
GITHUB_STAGES = ("Pull request", "Merged")  # not built yet: shown as pending


@dataclass(frozen=True)
class Facts:
    """What is known about one request. Built from ServiceNow and the portal store, never from ticket text."""

    exists: bool = True
    intent: bool = False  # an intent was written to the ticket
    approval: str | None = None  # None, "requested", "approved" or "rejected"
    bound: bool = False  # what was approved is recorded
    plan: bool = False
    passed: bool | None = None  # None until the check ran
    proposal_failed: bool = False


@dataclass(frozen=True)
class Stage:
    name: str
    status: str  # done | current | pending | blocked
    note: str = ""


def stages(f: Facts) -> list[Stage]:
    """Eight stages, in order. Exactly one is 'current' (the next thing to happen) unless a stage is blocked or all are done."""
    flags = [
        f.exists,
        f.intent,
        f.approval == "approved",
        f.bound,
        f.plan,
        f.passed is True,
        False,  # a pull request exists: not built yet
        False,  # merged: not built yet
    ]
    blocked = {
        1: "the model gave no usable intent" if f.proposal_failed else "",
        2: "the manager rejected it" if f.approval == "rejected" else "",
        5: "the check blocked the plan" if f.passed is False else "",
    }
    out, current_set = [], False
    for index, name in enumerate(STAGES):
        note = ""
        if index in blocked and blocked[index]:
            status, note = "blocked", blocked[index]
            current_set = True
        elif flags[index]:
            status = "done"
        elif not current_set and name not in GITHUB_STAGES:
            status, current_set = "current", True
            note = _waiting_for(index, f)
        else:
            status = "pending"
            note = "GitHub comes next" if name in GITHUB_STAGES else ""
        out.append(Stage(name, status, note))
    return out


def _waiting_for(index: int, f: Facts) -> str:
    return {
        1: "the agent is proposing an intent",
        2: "waiting for the manager" if f.approval in (None, "requested") else "",
        3: "recording what was approved",
        4: "the plan is being made",
        5: "the plan is being checked",
    }.get(index, "")


def summary(f: Facts) -> str:
    """One plain sentence for the request list."""
    if f.proposal_failed:
        return "The agent could not propose an intent"
    if f.approval == "rejected":
        return "Rejected by the manager"
    if f.passed is False:
        return "Blocked by IntentGuard"
    if f.passed is True:
        return "Checked: ready for the pull request (GitHub is next)"
    if f.plan:
        return "Plan made, being checked"
    if f.bound:
        return "Approved and recorded, making the plan"
    if f.approval == "approved":
        return "Approved, recording"
    if f.intent:
        return "Waiting for the manager"
    return "Waiting for the agent"
