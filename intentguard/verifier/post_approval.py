"""Which change events after an approval are ServiceNow's own bookkeeping, and which block.

Rule (docs/PLAN_ticket_source.md, section 4): any comment, attachment or field change by anyone after approval
invalidates it. The same second as the decision counts as after. Two narrow exceptions exist, and both are DATA in
this module, kept apart:

1. POST_APPROVAL_ALLOWLIST: the bookkeeping ServiceNow itself writes when an approval is decided, observed on a
   real instance (see "Post-approval bookkeeping (observed)" in the plan). An event is ignored only if its
   (table, field, actor kind) triple is in the list AND it is after the decision. The actor must be the approver
   recorded on the approval record, or exactly "system". Nothing else is ever ignored by this list: not
   u_proposed_intent, not a catalog variable, not a comment, a work note or an attachment.
2. AGENT_OWNED: IntentGuard's own writes, only when written by the agent account: its work-note journal entries
   (kind WORK_NOTE) and the audited fields u_ig_state, state, u_intent_hash and work_notes (kind FIELD). On the real
   instance one agent work note produces BOTH a journal entry and an audit row for the work_notes field, so both are
   listed; nothing else about work_notes is excluded (another actor, or another table, still blocks).

No ticket text is involved: the inputs are ChangeEvent metadata and the approval evidence.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from intentguard.ticket_source import ApprovalEvidence, ApprovalRecord, ApprovalState, ChangeEvent, ChangeKind

SYSTEM_USER = "system"  # compared exactly: no case folding, no trimming


class ActorKind(str, Enum):
    APPROVER_OF_RECORD = "approver_of_record"
    SYSTEM = "system"


@dataclass(frozen=True)
class AllowedBookkeeping:
    table: str
    field: str
    actor: ActorKind


# Observed on RITM0010009 (approved through the API; see the plan). Exactly these five, nothing more.
POST_APPROVAL_ALLOWLIST: frozenset[AllowedBookkeeping] = frozenset({
    AllowedBookkeeping("sysapproval_approver", "approval_source", ActorKind.APPROVER_OF_RECORD),
    AllowedBookkeeping("sc_req_item", "approval", ActorKind.APPROVER_OF_RECORD),
    AllowedBookkeeping("sc_req_item", "approval", ActorKind.SYSTEM),
    AllowedBookkeeping("sc_req_item", "approval_history", ActorKind.SYSTEM),
    AllowedBookkeeping("sc_req_item", "approval_set", ActorKind.SYSTEM),
})  # fmt: skip

# Only these kinds can be bookkeeping. A comment, work note, attachment or deletion is never ignored by the list,
# whatever field name it carries.
IGNORABLE_KINDS: frozenset[ChangeKind] = frozenset({ChangeKind.FIELD, ChangeKind.APPROVAL})

# IntentGuard's own writes, separate from the list above (plan section 4, exclusion 1).
AGENT_OWNED_FIELDS: frozenset[tuple[str, str]] = frozenset({
    ("sc_req_item", "u_ig_state"),
    ("sc_req_item", "state"),
    ("sc_req_item", "u_intent_hash"),
    ("sc_req_item", "work_notes"),  # the audit row that accompanies the agent's work-note journal entry
})  # fmt: skip
AGENT_WORK_NOTE_TABLE = "sc_req_item"


def _second(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc).replace(microsecond=0)


def approver_of_records(approvals: Sequence[ApprovalRecord]) -> str | None:
    """The user name of the approver on the single approved record; None unless there is exactly one record and it
    is approved (anything else is already a failure elsewhere, and then no approver-actor exception applies)."""
    if len(approvals) != 1 or approvals[0].state is not ApprovalState.APPROVED:
        return None
    return approvals[0].approver.user_name


def approver_of_record(evidence: ApprovalEvidence) -> str | None:
    return approver_of_records(evidence.approvals)


def is_after_decision(event: ChangeEvent, decided_at: datetime) -> bool:
    """One-second resolution; the same second as the decision counts as after."""
    return _second(event.at) >= _second(decided_at)


def matches_allowlist(event: ChangeEvent, approver_user_name: str | None) -> bool:
    if event.kind not in IGNORABLE_KINDS or not event.field:
        return False
    if event.by == SYSTEM_USER:
        actor = ActorKind.SYSTEM
    elif approver_user_name is not None and event.by == approver_user_name:
        actor = ActorKind.APPROVER_OF_RECORD
    else:
        return False
    return AllowedBookkeeping(event.table, event.field, actor) in POST_APPROVAL_ALLOWLIST


def is_ignorable(event: ChangeEvent, *, decided_at: datetime, approver_user_name: str | None) -> bool:
    """True only for allow-listed bookkeeping that is after the decision."""
    return is_after_decision(event, decided_at) and matches_allowlist(event, approver_user_name)


def is_agent_owned(event: ChangeEvent, agent_user_name: str) -> bool:
    if event.by != agent_user_name:
        return False
    if event.kind is ChangeKind.WORK_NOTE:
        return event.table == AGENT_WORK_NOTE_TABLE
    return event.kind is ChangeKind.FIELD and (event.table, event.field or "") in AGENT_OWNED_FIELDS


def blocking_events(
    events: Iterable[ChangeEvent],
    *,
    decided_at: datetime,
    approver_user_name: str | None,
    agent_user_name: str,
) -> list[ChangeEvent]:
    """The events that invalidate the approval: after the decision, and neither allow-listed bookkeeping nor one of
    IntentGuard's own writes. Events before the decision are not changes after approval and are left out."""
    if decided_at.tzinfo is None or decided_at.utcoffset() is None:
        raise ValueError("decided_at must be timezone-aware")
    return [
        e for e in events
        if is_after_decision(e, decided_at)
        and not matches_allowlist(e, approver_user_name)
        and not is_agent_owned(e, agent_user_name)
    ]  # fmt: skip
