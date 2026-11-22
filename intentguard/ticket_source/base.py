"""The ticket_source interface and its data models.

Trust notes:
- Catalog `variables` are typed and structured but NOT trusted: the requester can be the attacker. Only the
  approved intent is the trust root.
- Free text lives only in `Ticket.untrusted_text`, for the agent. The verifier side (ChangeEvent,
  ApprovalEvidence) carries metadata only: no comment bodies, no old/new field values.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Annotated, Protocol, runtime_checkable

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from intentguard.ticket_source.states import IGState

if TYPE_CHECKING:
    from intentguard.intent import Intent


def _require_utc(value: datetime) -> datetime:
    """Timestamps must be timezone-aware; they are normalised to UTC (ServiceNow REST returns UTC)."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware (UTC)")
    return value.astimezone(timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_require_utc)]


MAX_FIELD_BYTES = 64 * 1024  # upper bound for any text a source is asked to store

INTENT_HASH_PATTERN = r"[0-9a-f]{64}"  # SHA-256, lowercase hex


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ----- Identity -----


class TicketRef(_Model):
    """Points at one requested item (sc_req_item)."""

    sys_id: str = Field(min_length=1)
    number: str = Field(min_length=1)  # e.g. RITM0010001


class UserRef(_Model):
    sys_id: str = Field(min_length=1)
    user_name: str = Field(min_length=1)
    active: bool = True


# ----- Ticket -----


class UntrustedText(_Model):
    """Everything a person typed. For the agent only; never passed to the verifier or logged.

    The fields are hidden from repr so the text does not leak into logs or tracebacks.
    """

    short_description: str = Field(default="", repr=False)
    description: str = Field(default="", repr=False)
    justification: str = Field(default="", repr=False)  # the catalog form's free-text justification


class Ticket(_Model):
    ref: TicketRef
    request_sys_id: str = Field(min_length=1)  # the parent request (sc_request)
    catalog_item: str
    requested_for: UserRef
    opened_by: UserRef
    assignment_group: str = ""
    ig_state: IGState | None = None  # u_ig_state; None until IntentGuard picks the ticket up
    created_at: UtcDatetime
    # Catalog variables as the form stored them: structured, NOT trusted.
    variables: dict[str, str] = Field(default_factory=dict)
    # What the agent proposed (u_proposed_intent) and the fingerprint IntentGuard recorded (u_intent_hash).
    # Stored text only: the approved intent, bound by the hash, is the trust root, not this field by itself.
    proposed_intent: str | None = None
    intent_hash: str | None = Field(
        default=None,
        description="The on-ticket u_intent_hash: display only, never trusted. The binding record kept by IntentGuard is the trust root.",
    )
    untrusted_text: UntrustedText = Field(default_factory=UntrustedText)


# ----- Changes after approval (metadata only) -----


class ChangeKind(str, Enum):
    COMMENT = "comment"  # customer-visible comment (sys_journal_field)
    WORK_NOTE = "work_note"  # internal note (sys_journal_field)
    ATTACHMENT = "attachment"  # sys_attachment added
    ATTACHMENT_DELETED = "attachment_deleted"  # sys_audit_delete
    FIELD = "field"  # audited field change (sys_audit)
    VARIABLE = "variable"  # catalog variable change (sc_item_option)
    APPROVAL = "approval"  # change to a sysapproval_approver record


class ChangeEvent(_Model):
    """One change on the RITM or its parent request. Deliberately has no body or old/new value."""

    kind: ChangeKind
    table: str  # sc_req_item, sc_request, sc_item_option, sysapproval_approver, sys_attachment, ...
    # The record that changed. For comments and work notes: the record they were written on (the RITM or its
    # parent request), like sys_journal_field.element_id. For the rest: the changed record itself.
    record_sys_id: str
    field: str | None = None
    at: UtcDatetime
    by: str  # user_name of whoever made the change


# ----- Approval evidence -----


class ApprovalState(str, Enum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    NOT_REQUIRED = "not_required"
    CANCELLED = "cancelled"


class ApprovalRecord(_Model):
    """One sysapproval_approver row. State always comes from the record, never from text."""

    sys_id: str
    state: ApprovalState
    approver: UserRef
    decided_at: UtcDatetime | None = None  # from the sys_audit row of the state change
    decided_by: str | None = None  # user_name that changed the state (delegation shows here)


class ApprovalEvidence(_Model):
    """What the verifier needs for approval and separation-of-duties checks."""

    ticket: TicketRef
    requester: UserRef  # opened_by
    requested_for: UserRef
    # Both managers are given because a request can be opened on someone else's behalf. None = no manager set.
    requester_manager: UserRef | None = None  # manager of `requester` (opened_by)
    requested_for_manager: UserRef | None = None  # manager of `requested_for`
    approvals: list[ApprovalRecord] = Field(default_factory=list)  # all approval records on the RITM


# ----- Interface -----


@runtime_checkable
class TicketSource(Protocol):
    """A source of tickets: the ServiceNow Table API in production, local JSON in tests."""

    def list_new_tickets(self, limit: int = 25) -> list[TicketRef]:
        """New tickets for our catalog items, assigned to Cloud Infra, with no IntentGuard state yet."""
        ...

    def get_ticket(self, ref: TicketRef) -> Ticket: ...

    def get_changes_since(self, ref: TicketRef, since: datetime) -> list[ChangeEvent]:
        """Comments, work notes, attachments, deleted attachments, audited field/variable changes and
        approval-record changes on the RITM and its parent request. Timestamps have one-second resolution, so
        an event is returned when its second is the same as or later than the second of `since`: an event in
        the same second as `since` counts as after it. Ordered by time. Metadata only. Includes the agent's
        own events; the verifier filters those."""
        ...

    def get_approval(self, ref: TicketRef) -> ApprovalEvidence: ...

    def write_proposed_intent(self, ref: TicketRef, intent_json: str) -> None: ...

    def propose_intent(self, ticket: "TicketRef | Ticket", intent: "Intent") -> None:
        """Write ONLY u_proposed_intent (the canonical JSON of a validated Intent that names this ticket), as the
        agent, with read-back. The intent is written exactly once: raises IntentAlreadyWrittenError if
        u_proposed_intent is already non-empty or an approval record exists in any state."""
        ...

    def write_intent_hash(self, ref: TicketRef, intent_hash: str) -> None: ...

    def add_work_note(self, ref: TicketRef, text: str) -> None:
        """A work note (internal). Never a customer-visible comment."""
        ...

    def set_state(self, ref: TicketRef, state: IGState, *, rejected: bool = False) -> None:
        """Set u_ig_state and the mapped RITM state. `rejected` only matters for CLOSED."""
        ...
