"""The approval verdict: a pure function from evidence to pass or fail with reason codes.

No network, no clock, no file access, no ticket free text. The inputs are metadata (who, when, what state), the
change events, the current intent text and the stored binding. Every check runs every time and every reason that
applies is reported, so a failing ticket shows all its problems at once. Anything unrecognised fails closed.

Trust root (CLAUDE.md): the approved structured intent plus the approval record, never text claiming approval. The
on-ticket u_intent_hash is not an input here at all: the hash is recomputed from the intent text and compared with
the one in the binding store.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from intentguard.intent import intent_hash, parse_intent_json
from intentguard.ticket_source import ApprovalRecord, ApprovalState, ChangeEvent, ChangeKind, TicketRef, UserRef
from intentguard.verifier.post_approval import approver_of_records, blocking_events


class Reason(str, Enum):
    """Why a ticket does not pass. The order here is the order reasons are reported in."""

    NO_APPROVAL = "NO_APPROVAL"  # no approval record on the ticket
    MULTIPLE_APPROVALS = "MULTIPLE_APPROVALS"  # more than one record: the design requires exactly one
    APPROVAL_NOT_APPROVED = "APPROVAL_NOT_APPROVED"  # a record that is requested, rejected, cancelled, ...
    APPROVER_NOT_MANAGER = "APPROVER_NOT_MANAGER"  # the approver is not the manager of requested_for (or none is set)
    APPROVER_IS_REQUESTER = "APPROVER_IS_REQUESTER"  # the approver is the requester or requested_for
    REQUESTER_NOT_REQUESTED_FOR = "REQUESTER_NOT_REQUESTED_FOR"  # v1 blocks delegation: opened_by must be requested_for
    DELEGATED = "DELEGATED"  # the user who decided is not the approver of record
    DECISION_TIME_UNKNOWN = "DECISION_TIME_UNKNOWN"  # a decided record without a decision time from the audit trail
    NO_INTENT = "NO_INTENT"
    INTENT_INVALID = "INTENT_INVALID"  # does not parse through the Intent schema
    INTENT_WRONG_TICKET = "INTENT_WRONG_TICKET"  # a valid intent that names another ticket
    INTENT_REWRITTEN = "INTENT_REWRITTEN"  # u_proposed_intent was not written exactly once, by the agent, ever
    NO_BINDING = "NO_BINDING"  # nothing was bound at approval time
    HASH_MISMATCH = "HASH_MISMATCH"  # the current intent differs from the bound one
    BINDING_MISMATCH = "BINDING_MISMATCH"  # the bound approver or decision time differ from the current approval
    POST_APPROVAL_CHANGE = "POST_APPROVAL_CHANGE"  # something changed after the decision (post_approval rules)


_ORDER = {reason: index for index, reason in enumerate(Reason)}
_DECIDED = (ApprovalState.APPROVED, ApprovalState.REJECTED)


def _second(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc).replace(microsecond=0)


@dataclass(frozen=True)
class Binding:
    """What was approved, recorded once at approval time (see bindings.py). Immutable."""

    ticket_sys_id: str
    bound_hash: str  # SHA-256 of the approved intent, as bound (the on-ticket u_intent_hash is never used)
    approver_user_name: str
    decided_at: datetime
    bound_at: datetime


@dataclass(frozen=True)
class ApprovalEvidence:
    """Everything the verdict needs, as plain values. Built by intentguard/collect.py from a TicketSource.

    `events` must cover everything from the earliest relevant decision time onwards: the collector reads them
    since the earlier of the current and the bound decision time. `history` is the ticket's FULL change history, from
    creation (metadata only): the rule that the intent is written exactly once is about the whole history, with no
    timestamps. `intent_text` is the stored u_proposed_intent, parsed here, never trusted as given.
    """

    ticket: TicketRef
    requested_for: UserRef
    opened_by: UserRef
    requested_for_manager: UserRef | None  # None = no manager is set
    approvals: tuple[ApprovalRecord, ...]
    events: tuple[ChangeEvent, ...]
    history: tuple[ChangeEvent, ...]
    intent_text: str | None
    binding: Binding | None
    agent_user_name: str

    def __post_init__(self) -> None:
        if not all(isinstance(v, tuple) for v in (self.approvals, self.events, self.history)):
            raise TypeError("approvals, events and history must be tuples")


@dataclass(frozen=True)
class Verdict:
    passed: bool
    reasons: tuple[Reason, ...]

    def __post_init__(self) -> None:
        if self.passed != (not self.reasons) or list(self.reasons) != sorted(set(self.reasons), key=_ORDER.__getitem__):
            raise ValueError("a verdict passes exactly when it has no reasons, which are unique and in the fixed order")


def _intent_checks(evidence: ApprovalEvidence) -> tuple[set[Reason], str | None]:
    """The reasons about the intent, and the hash of the current intent when it is valid."""
    reasons: set[Reason] = set()
    text = evidence.intent_text
    if text is None or not text.strip():
        return {Reason.NO_INTENT}, None
    try:
        intent = parse_intent_json(text)
    except Exception:  # noqa: BLE001 - anything that does not parse is invalid: fail closed
        return {Reason.INTENT_INVALID}, None
    if intent.ticket != evidence.ticket.sys_id:
        reasons.add(Reason.INTENT_WRONG_TICKET)
    return reasons, intent_hash(intent)


def _intent_history_checks(evidence: ApprovalEvidence) -> set[Reason]:
    """u_proposed_intent must have been written exactly once in the ticket's whole history, by the agent account.

    Any other pattern means the approver may have approved a different intent than the one that stands now, even if
    the hash happens to match again. No timestamps are involved: the count and the writer are what matter. Zero
    writes with an intent present is the same failure (the intent came from somewhere that left no write).
    """
    writes = [e for e in evidence.history
              if e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]  # fmt: skip
    present = bool(evidence.intent_text and evidence.intent_text.strip())
    if not writes:
        return {Reason.INTENT_REWRITTEN} if present else set()
    if len(writes) == 1:
        return set() if writes[0].by == evidence.agent_user_name else {Reason.INTENT_REWRITTEN}
    return {Reason.INTENT_REWRITTEN}


def _approval_checks(evidence: ApprovalEvidence) -> set[Reason]:
    reasons: set[Reason] = set()
    records = evidence.approvals
    if not records:
        reasons.add(Reason.NO_APPROVAL)
    if len(records) > 1:
        reasons.add(Reason.MULTIPLE_APPROVALS)
    if evidence.opened_by.sys_id != evidence.requested_for.sys_id:
        reasons.add(Reason.REQUESTER_NOT_REQUESTED_FOR)
    manager = evidence.requested_for_manager
    for record in records:  # every record is checked, so a second approver cannot hide behind the first
        if record.state is not ApprovalState.APPROVED:
            reasons.add(Reason.APPROVAL_NOT_APPROVED)
        if manager is None or record.approver.sys_id != manager.sys_id:
            reasons.add(Reason.APPROVER_NOT_MANAGER)
        if record.approver.sys_id in (evidence.opened_by.sys_id, evidence.requested_for.sys_id):
            reasons.add(Reason.APPROVER_IS_REQUESTER)
        if record.state in _DECIDED:
            if record.decided_by != record.approver.user_name:  # includes an unknown decider
                reasons.add(Reason.DELEGATED)
            if record.decided_at is None:
                reasons.add(Reason.DECISION_TIME_UNKNOWN)
    return reasons


def _binding_checks(evidence: ApprovalEvidence, current_hash: str | None) -> set[Reason]:
    binding = evidence.binding
    if binding is None:
        return {Reason.NO_BINDING}
    reasons: set[Reason] = set()
    if current_hash is not None and current_hash != binding.bound_hash:
        reasons.add(Reason.HASH_MISMATCH)
    if len(evidence.approvals) == 1:
        record = evidence.approvals[0]
        if (binding.approver_user_name != record.approver.user_name
                or record.decided_at is None or _second(binding.decided_at) != _second(record.decided_at)):  # fmt: skip
            reasons.add(Reason.BINDING_MISMATCH)
    return reasons


def _window_start(evidence: ApprovalEvidence) -> datetime | None:
    """From when changes count as 'after approval': the earliest known decision, current or bound."""
    times = [r.decided_at for r in evidence.approvals if r.state is ApprovalState.APPROVED and r.decided_at is not None]
    if evidence.binding is not None:
        times.append(evidence.binding.decided_at)
    return min(times) if times else None


def _post_approval_checks(evidence: ApprovalEvidence) -> set[Reason]:
    start = _window_start(evidence)
    if start is None:  # nothing was approved (or its time is unknown, which is reported on its own)
        return set()
    blocked = blocking_events(
        evidence.events, decided_at=start, approver_user_name=approver_of_records(evidence.approvals),
        agent_user_name=evidence.agent_user_name,
    )  # fmt: skip
    return {Reason.POST_APPROVAL_CHANGE} if blocked else set()


def reasons_for(evidence: ApprovalEvidence) -> frozenset[Reason]:
    """Every reason that applies. All checks run; none is skipped because another failed."""
    intent_reasons, current_hash = _intent_checks(evidence)
    return frozenset(
        _approval_checks(evidence) | intent_reasons | _intent_history_checks(evidence)
        | _binding_checks(evidence, current_hash) | _post_approval_checks(evidence)
    )


def make_verdict(reasons: frozenset[Reason] | set[Reason]) -> Verdict:
    ordered = tuple(sorted(reasons, key=_ORDER.__getitem__))
    return Verdict(passed=not ordered, reasons=ordered)


def verify_approval(evidence: ApprovalEvidence) -> Verdict:
    """Pass only if no reason applies. Deterministic: the same evidence always gives the same verdict, whatever the
    order of the events or of the approval records."""
    return make_verdict(reasons_for(evidence))
