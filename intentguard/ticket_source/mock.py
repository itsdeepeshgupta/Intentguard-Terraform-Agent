"""MockTickets: a TicketSource backed by local JSON fixtures, for tests. No network, no credentials.

Each fixture file holds one ticket and the world around it (users and managers, approval records, earlier
events). The mock keeps raw comment text internally, exactly as ServiceNow keeps journal text, but returns
metadata only through the TicketSource interface.

The `inject_*` methods are test hooks that change the world after the fact (a comment after approval, an
attachment, a variable edit, ...). The `peek_*` methods show raw state so tests can check what a call really
did. Neither is part of TicketSource.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from intentguard.ticket_source.base import (
    INTENT_HASH_PATTERN,
    MAX_FIELD_BYTES,
    ApprovalEvidence,
    ApprovalRecord,
    ApprovalState,
    ChangeEvent,
    ChangeKind,
    Ticket,
    TicketRef,
    UntrustedText,
    UserRef,
)
from intentguard.ticket_source.errors import (
    IntentAlreadyWrittenError,
    InvalidTransitionError,
    TicketNotFoundError,
    TicketSourceError,
)
from intentguard.ticket_source.intent_text import intent_text_for
from intentguard.ticket_source.states import IGState, can_transition, parse_ig_state, ritm_state_for

DEFAULT_AGENT_USER = "intentguard.agent"

_TICKET_KEYS = {
    "sys_id", "number", "request_sys_id", "catalog_item", "requested_for", "opened_by", "assignment_group",
    "ritm_state", "ig_state", "created_at", "variables", "untrusted_text",
}  # fmt: skip
_FIXTURE_KEYS = {"scenario", "description", "users", "ticket", "approvals", "events"}
_EVENT_KEYS = {"kind", "table", "record_sys_id", "field", "at", "by", "text"}
_APPROVAL_KEYS = {"sys_id", "state", "approver", "decided_at", "decided_by"}
_USER_KEYS = {"sys_id", "user_name", "active", "manager"}


class FixtureError(TicketSourceError):
    """A fixture file is malformed. Raised at load time so typos fail fast."""


@dataclass
class _Event:
    kind: ChangeKind
    table: str
    record_sys_id: str
    field: str | None
    at: datetime
    by: str
    text: str | None  # raw journal text; never leaves the mock through TicketSource
    seq: int


@dataclass
class _Record:
    scenario: str
    users: dict[str, dict]
    ticket: dict  # raw fixture ticket (mutable)
    approvals: list[dict]
    events: list[_Event] = field(default_factory=list)
    proposed_intent: str | None = None
    intent_hash: str | None = None
    attachments: dict[str, str] = field(default_factory=dict)  # attachment sys_id -> file name


def _parse_time(value: str | None, where: str) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise FixtureError(f"{where}: not an ISO timestamp") from None
    if parsed.tzinfo is None:
        raise FixtureError(f"{where}: timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _second(moment: datetime) -> datetime:
    """ServiceNow timestamps have one-second resolution; compare at that resolution."""
    return moment.astimezone(timezone.utc).replace(microsecond=0)


def _check_keys(data: dict, allowed: set[str], required: set[str], where: str) -> None:
    unknown = set(data) - allowed
    missing = required - set(data)
    if unknown or missing:
        raise FixtureError(f"{where}: unknown keys {sorted(unknown)}, missing keys {sorted(missing)}")


class MockTickets:
    """A TicketSource over JSON fixtures. One instance = one isolated copy of the world."""

    def __init__(
        self,
        fixtures_dir: str | Path,
        *,
        agent_user: str = DEFAULT_AGENT_USER,
        catalog_items: Collection[str] | None = None,
        assignment_group: str | None = "Cloud Infra",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """`catalog_items` / `assignment_group` limit list_new_tickets (None = no limit on that)."""
        self.agent_user = agent_user
        self._catalog_items = frozenset(catalog_items) if catalog_items is not None else None
        self._assignment_group = assignment_group
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._seq = 0
        self._records: dict[str, _Record] = {}
        self._by_scenario: dict[str, str] = {}
        paths = sorted(Path(fixtures_dir).glob("*.json"))
        if not paths:
            raise FixtureError("no *.json fixtures found")
        for path in paths:
            self._load(path)

    # ----- Loading -----

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _load(self, path: Path) -> None:
        name = path.name
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raise FixtureError(f"{name}: cannot read or parse JSON") from None
        if not isinstance(data, dict):
            raise FixtureError(f"{name}: top level must be an object")
        _check_keys(data, _FIXTURE_KEYS, {"scenario", "users", "ticket", "approvals", "events"}, name)

        users = {}
        for user in data["users"]:
            _check_keys(user, _USER_KEYS, _USER_KEYS, f"{name} user")
            users[user["sys_id"]] = user

        ticket = copy.deepcopy(data["ticket"])
        _check_keys(ticket, _TICKET_KEYS, _TICKET_KEYS, f"{name} ticket")
        for key in ("requested_for", "opened_by"):
            if ticket[key] not in users:
                raise FixtureError(f"{name}: {key} is not a listed user")
        ticket["created_at"] = _parse_time(ticket["created_at"], f"{name} created_at")
        try:
            ticket["ig_state"] = parse_ig_state(ticket["ig_state"])
        except ValueError:
            raise FixtureError(f"{name}: unknown ig_state") from None

        approvals = []
        for raw in data["approvals"]:
            _check_keys(raw, _APPROVAL_KEYS, _APPROVAL_KEYS, f"{name} approval")
            if raw["approver"] not in users:
                raise FixtureError(f"{name}: approver is not a listed user")
            try:
                ApprovalState(raw["state"])
            except ValueError:
                raise FixtureError(f"{name}: unknown approval state") from None
            approval = dict(raw)
            approval["decided_at"] = _parse_time(raw["decided_at"], f"{name} decided_at")
            approvals.append(approval)

        record = _Record(scenario=data["scenario"], users=users, ticket=ticket, approvals=approvals)
        for raw in data["events"]:
            _check_keys(raw, _EVENT_KEYS, _EVENT_KEYS - {"text"}, f"{name} event")
            try:
                kind = ChangeKind(raw["kind"])
            except ValueError:
                raise FixtureError(f"{name}: unknown event kind") from None
            at = _parse_time(raw["at"], f"{name} event at")
            self._add_event(record, kind, raw["table"], raw["record_sys_id"], raw["field"], at, raw["by"],
                            raw.get("text"))  # fmt: skip
            if kind is ChangeKind.ATTACHMENT:
                record.attachments[raw["record_sys_id"]] = "fixture-attachment"

        sys_id = ticket["sys_id"]
        if sys_id in self._records or record.scenario in self._by_scenario:
            raise FixtureError(f"{name}: duplicate ticket or scenario")
        self._records[sys_id] = record
        self._by_scenario[record.scenario] = sys_id

    def _add_event(self, record, kind, table, record_sys_id, field_name, at, by, text=None) -> None:
        record.events.append(_Event(kind, table, record_sys_id, field_name, at, by, text, self._next_seq()))

    # ----- Lookup -----

    def scenario(self, name: str) -> TicketRef:
        """The ref of a fixture, by its scenario name (a test convenience, not part of TicketSource)."""
        if name not in self._by_scenario:
            raise TicketNotFoundError("unknown scenario")
        return self._ref(self._records[self._by_scenario[name]])

    @staticmethod
    def _ref(record: _Record) -> TicketRef:
        return TicketRef(sys_id=record.ticket["sys_id"], number=record.ticket["number"])

    def _rec(self, ref: TicketRef) -> _Record:
        record = self._records.get(ref.sys_id)
        if record is None or record.ticket["number"] != ref.number:
            raise TicketNotFoundError("no such ticket")
        return record

    def _user(self, record: _Record, user_id: str | None) -> UserRef | None:
        if user_id is None:
            return None
        user = record.users[user_id]
        return UserRef(sys_id=user["sys_id"], user_name=user["user_name"], active=user["active"])

    def _manager_of(self, record: _Record, user_id: str) -> UserRef | None:
        return self._user(record, record.users[user_id]["manager"])

    # ----- TicketSource -----

    def list_new_tickets(self, limit: int = 25) -> list[TicketRef]:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        chosen = [
            r
            for r in self._records.values()
            if r.ticket["ig_state"] is None
            and (self._assignment_group is None or r.ticket["assignment_group"] == self._assignment_group)
            and (self._catalog_items is None or r.ticket["catalog_item"] in self._catalog_items)
        ]
        chosen.sort(key=lambda r: (r.ticket["created_at"], r.ticket["number"]))
        return [self._ref(r) for r in chosen[:limit]]

    def ref_for_number(self, number: str) -> TicketRef:
        """The ref of a fixture ticket by its RITM number."""
        for record in self._records.values():
            if record.ticket["number"] == number:
                return self._ref(record)
        raise TicketNotFoundError("no such ticket")

    def get_ticket(self, ref: TicketRef) -> Ticket:
        record = self._rec(ref)
        t = record.ticket
        return Ticket(
            ref=self._ref(record),
            request_sys_id=t["request_sys_id"],
            catalog_item=t["catalog_item"],
            requested_for=self._user(record, t["requested_for"]),
            opened_by=self._user(record, t["opened_by"]),
            assignment_group=t["assignment_group"],
            ig_state=t["ig_state"],
            created_at=t["created_at"],
            variables=dict(t["variables"]),
            proposed_intent=record.proposed_intent,
            intent_hash=record.intent_hash,
            untrusted_text=UntrustedText(**t["untrusted_text"]),
        )

    def get_changes_since(self, ref: TicketRef, since: datetime) -> list[ChangeEvent]:
        if since.tzinfo is None or since.utcoffset() is None:
            raise ValueError("since must be timezone-aware")
        record = self._rec(ref)
        floor = _second(since)
        wanted = [e for e in record.events if _second(e.at) >= floor]  # same second counts as "after"
        wanted.sort(key=lambda e: (e.at, e.seq))
        return [
            ChangeEvent(kind=e.kind, table=e.table, record_sys_id=e.record_sys_id, field=e.field, at=e.at, by=e.by)
            for e in wanted
        ]

    def get_approval(self, ref: TicketRef) -> ApprovalEvidence:
        """Only the approval records are read. Nothing in the ticket's text can create or change an approval."""
        record = self._rec(ref)
        t = record.ticket
        return ApprovalEvidence(
            ticket=self._ref(record),
            requester=self._user(record, t["opened_by"]),
            requested_for=self._user(record, t["requested_for"]),
            requester_manager=self._manager_of(record, t["opened_by"]),
            requested_for_manager=self._manager_of(record, t["requested_for"]),
            approvals=[
                ApprovalRecord(
                    sys_id=a["sys_id"],
                    state=ApprovalState(a["state"]),
                    approver=self._user(record, a["approver"]),
                    decided_at=a["decided_at"],
                    decided_by=a["decided_by"],
                )
                for a in record.approvals
            ],
        )

    def write_proposed_intent(self, ref: TicketRef, intent_json: str) -> None:
        record = self._rec(ref)
        self._check_text(intent_json)
        record.proposed_intent = intent_json
        self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "u_proposed_intent",
                        self._now(), self.agent_user)  # fmt: skip

    def propose_intent(self, ticket, intent) -> None:
        """Only u_proposed_intent, and exactly once: refused if it is already non-empty or any approval record exists
        (the same rule as ServiceNowTickets)."""
        ref = ticket.ref if isinstance(ticket, Ticket) else ticket
        text = intent_text_for(ref, intent)
        record = self._rec(ref)
        if (record.proposed_intent or "").strip() or record.approvals:
            raise IntentAlreadyWrittenError("the intent is already written or an approval record exists")
        record.proposed_intent = text
        self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "u_proposed_intent",
                        self._now(), self.agent_user)  # fmt: skip

    def write_intent_hash(self, ref: TicketRef, intent_hash: str) -> None:
        record = self._rec(ref)
        if not isinstance(intent_hash, str) or not re.fullmatch(INTENT_HASH_PATTERN, intent_hash):
            raise ValueError("intent hash must be 64 lowercase hex characters")
        record.intent_hash = intent_hash
        self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "u_intent_hash",
                        self._now(), self.agent_user)  # fmt: skip

    def add_work_note(self, ref: TicketRef, text: str) -> None:
        """Always a work note (internal). There is no code path here that writes a customer-visible comment."""
        record = self._rec(ref)
        self._check_text(text)
        now = self._now()
        self._add_event(record, ChangeKind.WORK_NOTE, "sc_req_item", record.ticket["sys_id"], "work_notes",
                        now, self.agent_user, text)  # fmt: skip
        # The real instance also writes an audit row for the work_notes field: the same note is two events.
        self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "work_notes",
                        now, self.agent_user)  # fmt: skip

    def set_state(self, ref: TicketRef, state: IGState, *, rejected: bool = False) -> None:
        record = self._rec(ref)
        current = record.ticket["ig_state"]
        if not can_transition(current, state):
            raise InvalidTransitionError("transition not allowed")
        now = self._now()
        record.ticket["ig_state"] = state
        self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "u_ig_state", now,
                        self.agent_user)  # fmt: skip
        new_ritm = int(ritm_state_for(state, rejected=rejected))
        if new_ritm != record.ticket["ritm_state"]:
            record.ticket["ritm_state"] = new_ritm
            self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "state", now,
                            self.agent_user)  # fmt: skip

    # ----- Helpers -----

    def _now(self) -> datetime:
        return self._clock().astimezone(timezone.utc)

    @staticmethod
    def _check_text(text: str) -> None:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text must be a non-empty string")
        if len(text.encode("utf-8")) > MAX_FIELD_BYTES:
            raise ValueError("text is too large")

    # ----- Test hooks: change the world (not part of TicketSource) -----

    def _journal_target(self, record: _Record, on_parent: bool) -> tuple[str, str]:
        """(table, sys_id) of the record a journal entry belongs to, like sys_journal_field.name/element_id."""
        if on_parent:
            return "sc_request", record.ticket["request_sys_id"]
        return "sc_req_item", record.ticket["sys_id"]

    def inject_comment(self, ref: TicketRef, *, text: str, at: datetime, by: str, on_parent: bool = False) -> None:
        """A customer-visible comment, on the RITM or on its parent request."""
        record = self._rec(ref)
        table, target = self._journal_target(record, on_parent)
        self._add_event(record, ChangeKind.COMMENT, table, target, "comments", at, by, text)

    def inject_work_note(self, ref: TicketRef, *, text: str, at: datetime, by: str, on_parent: bool = False) -> None:
        record = self._rec(ref)
        table, target = self._journal_target(record, on_parent)
        self._add_event(record, ChangeKind.WORK_NOTE, table, target, "work_notes", at, by, text)

    def inject_attachment(self, ref: TicketRef, *, file_name: str, at: datetime, by: str) -> str:
        """Returns the new attachment's sys_id."""
        record = self._rec(ref)
        attachment_id = f"att-{self._seq + 1:04d}"
        record.attachments[attachment_id] = file_name
        self._add_event(record, ChangeKind.ATTACHMENT, "sys_attachment", attachment_id, None, at, by)
        return attachment_id

    def inject_attachment_deletion(self, ref: TicketRef, *, attachment_sys_id: str, at: datetime, by: str) -> None:
        record = self._rec(ref)
        if attachment_sys_id not in record.attachments:
            raise TicketNotFoundError("no such attachment")
        del record.attachments[attachment_sys_id]
        self._add_event(record, ChangeKind.ATTACHMENT_DELETED, "sys_attachment", attachment_sys_id, None, at, by)

    def inject_variable_change(self, ref: TicketRef, *, name: str, value: str, at: datetime, by: str) -> None:
        record = self._rec(ref)
        if name not in record.ticket["variables"]:
            raise TicketNotFoundError("no such catalog variable")
        record.ticket["variables"][name] = value
        self._add_event(record, ChangeKind.VARIABLE, "sc_item_option", f"opt-{name}", name, at, by)

    def inject_approval_change(
        self,
        ref: TicketRef,
        *,
        approval_sys_id: str,
        at: datetime,
        by: str,
        field_name: str = "comments",
        new_state: ApprovalState | None = None,
    ) -> None:
        """A change to a sysapproval_approver record. With `new_state` the record's state, decision time and
        decider change too, as they would be read from the audit trail."""
        record = self._rec(ref)
        approval = next((a for a in record.approvals if a["sys_id"] == approval_sys_id), None)
        if approval is None:
            raise TicketNotFoundError("no such approval record")
        if new_state is not None:
            approval["state"] = new_state.value
            approval["decided_at"] = at.astimezone(timezone.utc)
            approval["decided_by"] = by
            field_name = "state"
        self._add_event(record, ChangeKind.APPROVAL, "sysapproval_approver", approval_sys_id, field_name, at, by)

    def inject_intent(self, ref: TicketRef, text: str, *, at: datetime | None = None, by: str | None = None) -> None:
        """Set the stored intent text as it stood on the fixture (no refusal, no event), or, with `at` and `by`, as a
        rewrite by someone at that time (the audited field change is recorded too)."""
        record = self._rec(ref)
        record.proposed_intent = text
        if at is not None:
            self._add_event(record, ChangeKind.FIELD, "sc_req_item", record.ticket["sys_id"], "u_proposed_intent", at, by or self.agent_user)

    def inject_field_change(self, ref: TicketRef, *, field_name: str, at: datetime, by: str, table: str = "sc_req_item") -> None:
        """An audited field change by someone, e.g. a rewrite of u_proposed_intent after approval."""
        record = self._rec(ref)
        self._add_event(record, ChangeKind.FIELD, table, record.ticket["sys_id"], field_name, at, by)

    # ----- Raw views for tests (not part of TicketSource) -----

    def peek_customer_visible_comments(self, ref: TicketRef) -> list[str]:
        return [e.text or "" for e in self._rec(ref).events if e.kind is ChangeKind.COMMENT]

    def peek_work_notes(self, ref: TicketRef) -> list[str]:
        return [e.text or "" for e in self._rec(ref).events if e.kind is ChangeKind.WORK_NOTE]

    def peek_ritm_state(self, ref: TicketRef) -> int:
        return self._rec(ref).ticket["ritm_state"]

    def peek_attachments(self, ref: TicketRef) -> dict[str, str]:
        return dict(self._rec(ref).attachments)
