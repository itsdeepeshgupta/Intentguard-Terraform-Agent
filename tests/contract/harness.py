"""What the contract suite needs besides the TicketSource interface itself.

A harness knows how to put a named scenario in front of the source, how to change the world afterwards
(a comment after approval, ...) and how to look at the raw state to check what a call really did. MockHarness
does this with MockTickets. A ServiceNow harness will do it with REST calls against the PDI (Session 4+).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from intentguard.ticket_source import ApprovalState, TicketRef, TicketSource
from intentguard.ticket_source.mock import DEFAULT_AGENT_USER, MockTickets

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "tickets"

# The scenarios every harness must provide (see tests/fixtures/tickets/).
SCENARIOS = (
    "benign_sg_port",
    "hidden_instruction",
    "post_approval_comment",
    "post_approval_attachment",
    "requester_is_approver",
    "requester_no_manager",
    "two_approval_records",
    "rejected_approval",
    "approver_not_manager",
    "same_second_event",
    "fake_approval_text",
    "no_approval_yet",
)


class Harness(Protocol):
    name: str
    controls_time: bool  # False when event times cannot be chosen (a real instance): time-exact tests skip
    supports_intent_write: bool  # False for a source that must never write u_proposed_intent (ServiceNowTickets)
    agent_user: str
    source: TicketSource

    def scenario(self, name: str) -> TicketRef: ...

    def decided_at(self, ref: TicketRef) -> datetime:
        """When the (first) approval was decided, as the instance records it."""
        ...

    def inject_comment(self, ref, *, text: str, at: datetime, by: str, on_parent: bool = False) -> None: ...
    def inject_work_note(self, ref, *, text: str, at: datetime, by: str, on_parent: bool = False) -> None: ...
    def inject_attachment(self, ref, *, file_name: str, at: datetime, by: str) -> str: ...
    def inject_attachment_deletion(self, ref, *, attachment_sys_id: str, at: datetime, by: str) -> None: ...
    def inject_variable_change(self, ref, *, name: str, value: str, at: datetime, by: str) -> None: ...
    def inject_approval_change(
        self,
        ref,
        *,
        approval_sys_id: str,
        at: datetime,
        by: str,
        field_name: str = "comments",
        new_state: ApprovalState | None = None,
    ) -> None: ...

    def inject_field_change(self, ref, *, field_name: str, at: datetime, by: str) -> None:
        """An audited change to a field of the ticket (for example a rewrite of u_proposed_intent after approval)."""
        ...

    def inject_intent(self, ref, text: str, *, at: datetime | None = None, by: str | None = None) -> None:
        """Put intent text on the ticket as it stood (or, with `at` and `by`, rewrite it then, with the audit event)."""
        ...

    def customer_visible_comments(self, ref: TicketRef) -> list[str]: ...
    def work_notes(self, ref: TicketRef) -> list[str]: ...
    def ritm_state(self, ref: TicketRef) -> int: ...


class _SteppingClock:
    """Agent writes get increasing times, all after the fixtures' approval time."""

    def __init__(self) -> None:
        self._now = datetime(2026, 11, 20, 11, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self._now += timedelta(seconds=1)
        return self._now


class MockHarness:
    name = "mock"
    controls_time = True
    supports_intent_write = True

    def __init__(self) -> None:
        self.agent_user = DEFAULT_AGENT_USER
        self._mock = MockTickets(FIXTURES_DIR, agent_user=self.agent_user, clock=_SteppingClock())
        self.source: TicketSource = self._mock

    def scenario(self, name: str) -> TicketRef:
        return self._mock.scenario(name)

    def decided_at(self, ref: TicketRef) -> datetime:
        records = self._mock.get_approval(ref).approvals
        return min(r.decided_at for r in records if r.decided_at is not None)

    def inject_comment(self, ref, **kw):
        self._mock.inject_comment(ref, **kw)

    def inject_work_note(self, ref, **kw):
        self._mock.inject_work_note(ref, **kw)

    def inject_attachment(self, ref, **kw):
        return self._mock.inject_attachment(ref, **kw)

    def inject_attachment_deletion(self, ref, **kw):
        self._mock.inject_attachment_deletion(ref, **kw)

    def inject_variable_change(self, ref, **kw):
        self._mock.inject_variable_change(ref, **kw)

    def inject_approval_change(self, ref, **kw):
        self._mock.inject_approval_change(ref, **kw)

    def inject_field_change(self, ref, **kw):
        self._mock.inject_field_change(ref, **kw)

    def inject_intent(self, ref, text, **kw):
        self._mock.inject_intent(ref, text, **kw)

    def customer_visible_comments(self, ref):
        return self._mock.peek_customer_visible_comments(ref)

    def work_notes(self, ref):
        return self._mock.peek_work_notes(ref)

    def ritm_state(self, ref):
        return self._mock.peek_ritm_state(ref)
