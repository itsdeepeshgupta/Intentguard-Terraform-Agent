"""The stage bar of a request: pure functions from facts to stage states. No Streamlit, no I/O."""

from __future__ import annotations

from dataclasses import dataclass

STAGES = ("Request", "Intent", "Approval", "Recorded", "Plan", "Check", "Pull request", "Merged", "Closed")
GITHUB_STAGES = ("Pull request", "Merged", "Closed")  # need a source-control backend; without one they stay pending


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
    pr_state: str = ""  # "", "open", "merged" or "closed" (a pull request closed without a merge)
    applied: bool | None = None  # None until the merged change was applied
    verified: bool | None = None  # None until the created resources were checked
    closed: bool = False  # the ticket was closed by the agent
    scm: bool = False  # a source-control backend is connected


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
        f.pr_state in ("open", "merged"),
        f.pr_state == "merged" and f.applied is True and f.verified is True,
        f.closed,
    ]
    blocked = {
        1: "the model gave no usable intent" if f.proposal_failed else "",
        2: "the manager rejected it" if f.approval == "rejected" else "",
        5: "the check blocked the plan" if f.passed is False else "",
        6: "the pull request was closed without a merge" if f.pr_state == "closed" else "",
        7: "the merged change could not be applied" if f.applied is False else "the created resources did not verify" if f.verified is False else "",
    }
    out, current_set = [], False
    for index, name in enumerate(STAGES):
        note = ""
        if index in blocked and blocked[index]:
            status, note = "blocked", blocked[index]
            current_set = True
        elif flags[index]:
            status = "done"
        elif not current_set and (name not in GITHUB_STAGES or f.scm):
            status, current_set = "current", True
            note = _waiting_for(index, f)
        else:
            status = "pending"
            note = "source control is not connected" if name in GITHUB_STAGES and not f.scm else ""
        out.append(Stage(name, status, note))
    return out


def _waiting_for(index: int, f: Facts) -> str:
    return {
        1: "the agent is proposing an intent",
        2: "waiting for the manager" if f.approval in (None, "requested") else "",
        3: "recording what was approved",
        4: "the plan is being made",
        5: "the plan is being checked",
        6: "the agent is opening the pull request",
        7: "waiting for a human reviewer to merge" if f.pr_state == "open" else "",
        8: "the agent is closing the ticket",
    }.get(index, "")


def summary(f: Facts) -> str:
    """One plain sentence for the request list."""
    if f.proposal_failed:
        return "The agent could not propose an intent"
    if f.approval == "rejected":
        return "Rejected by the manager"
    if f.passed is False:
        return "Blocked by IntentGuard"
    if f.closed:
        return "Resolved and closed"
    if f.applied is False or f.verified is False or f.pr_state == "closed":
        return "Blocked after the pull request"
    if f.pr_state == "merged":
        return "Pull request merged, applying and verifying"
    if f.pr_state == "open":
        return "Pull request waiting for a reviewer"
    if f.passed is True:
        return "Checked: ready for the pull request"
    if f.plan:
        return "Plan made, being checked"
    if f.bound:
        return "Approved and recorded, making the plan"
    if f.approval == "approved":
        return "Approved, recording"
    if f.intent:
        return "Waiting for the manager"
    return "Waiting for the agent"


LIVE_STATUSES = ("Running pipeline", "Awaiting approval", "PR awaiting review", "PR merged, applying", "Verifying resources", "Resolved and closed", "Blocked")


def live_status(f: Facts) -> str:
    """One of LIVE_STATUSES for the dashboard chips."""
    if f.proposal_failed or f.approval == "rejected" or f.passed is False or f.applied is False or f.verified is False or f.pr_state == "closed":
        return "Blocked"
    if f.closed:
        return "Resolved and closed"
    if f.pr_state == "merged":
        return "Verifying resources" if f.applied is True else "PR merged, applying"
    if f.pr_state == "open":
        return "PR awaiting review"
    if f.approval in (None, "requested"):
        return "Awaiting approval" if f.intent else "Running pipeline"
    return "Running pipeline"
