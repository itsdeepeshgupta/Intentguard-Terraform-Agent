"""ServiceNowTickets: a TicketSource over the ServiceNow Table API.

Session 4b: the READ paths (list_new_tickets, get_ticket, get_changes_since, get_approval).
Session 4c: the WRITE paths, with the AGENT account only (never the evidence account, never admin):
set_state (u_ig_state and the mapped RITM state), write_intent_hash (u_intent_hash, display only) and add_work_note
(an internal work note, never a customer-visible comment), and propose_intent (u_proposed_intent ONLY, written
exactly once: refused if the field is already non-empty or any approval record exists). write_proposed_intent is deliberately NOT provided here. No write path touches a catalog
variable, and only propose_intent touches u_proposed_intent.

Accounts (all from .env, see config.Settings):
- the agent account reads the ticket, its variables, users and approval records;
- the evidence account reads sys_journal_field, sys_attachment, sys_audit and sys_audit_delete, which the agent
  account cannot read (ServiceNow answers 404). A 404 or 403 there is an ERROR, never "no changes".

Rules this module keeps:
- Free text (short description, description, free-text variables) goes only into Ticket.untrusted_text. Change
  events and approval evidence carry metadata only: no comment bodies, no old/new values, no file names.
- Every id that goes into an encoded query is a 32-character hex sys_id, and every name is checked by q().
- Approval state comes from sysapproval_approver rows, decision time and decider from sys_audit. Never from text.
- Timestamps are UTC with one-second resolution. The server-side time filter has a generous margin and the exact
  comparison is done here, so an event in the same second as `since` is always included.
- Paging never truncates silently: more rows than the page cap raises an error.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

from intentguard.config import Settings
from intentguard.ticket_source.base import (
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
from intentguard.ticket_source.base import INTENT_HASH_PATTERN, MAX_FIELD_BYTES
from intentguard.intent import Intent
from intentguard.ticket_source.errors import (
    IntentAlreadyWrittenError,
    InvalidTransitionError,
    TicketNotFoundError,
    TicketSourceError,
    TransportError,
)
from intentguard.ticket_source.intent_text import intent_text_for
from intentguard.ticket_source.snow_api import ApiProblem, error_text, q, table_get
from intentguard.ticket_source.states import IGState, can_transition, parse_ig_state, ritm_state_for

DEFAULT_CATALOG_ITEMS = ("Open Inbound Port",)
DEFAULT_ASSIGNMENT_GROUP = "Cloud Infra"
DEFAULT_FREE_TEXT_VARIABLES = frozenset({"justification"})
MULTI_LINE_TEXT = "2"  # item_option_new.type of a multi-line text variable: always treated as free text

PAGE_SIZE = 200
MAX_PAGES = 25  # 5000 rows; more than that is an error, not a silent cut-off
IN_CHUNK = 50  # ids per "IN" clause, to keep URLs short
TIME_MARGIN = timedelta(days=1)  # server-side filter slack; the exact comparison is local
MAX_NEW_TICKETS = 1000

# The only record and fields the write paths may ever touch. Catalog variables and comments are in neither set, so no
# code path here can write them. The agent's own fields and the intent are separate sets: set_state, the hash and the
# work note can never write the intent, and propose_intent can never write anything else.
WRITE_TABLE = "sc_req_item"
AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes"})
INTENT_FIELD = frozenset({"u_proposed_intent"})

_SYS_ID = re.compile(r"[0-9a-f]{32}")
_DELETED_TABLE_SYS_ID = re.compile(r"<table_sys_id>([0-9a-f]{32})</table_sys_id>")  # the only thing read from a payload
_APPROVAL_STATES = {s.value: s for s in ApprovalState}

# Journal elements that are comments and work notes; any other journal element is reported as a field change.
_JOURNAL_KINDS = {"comments": ChangeKind.COMMENT, "work_notes": ChangeKind.WORK_NOTE}


def _truthy(value) -> bool:
    return str(value).lower() == "true"


def _second(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc).replace(microsecond=0)


def _parse_time(value, what: str) -> datetime:
    try:
        return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        raise TicketSourceError(f"unexpected timestamp format in {what}") from None


def _format_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _sys_id(value, what: str) -> str:
    text = str(value or "")
    if not _SYS_ID.fullmatch(text):
        raise TicketSourceError(f"unexpected sys_id in {what}")
    return text


def _chunks(items: Iterable[str]) -> list[list[str]]:
    ordered = sorted(set(items))
    return [ordered[i : i + IN_CHUNK] for i in range(0, len(ordered), IN_CHUNK)]


class _Client:
    """GET for the reads, PATCH for the agent's own fields. ServiceNow sets a session cookie on a Basic-auth call and then lets it win over the
    credentials of the next call, so cookies are dropped before every request: the agent and evidence accounts
    must never silently act as each other."""

    def __init__(self, base_url: str, timeout: float, transport: httpx.BaseTransport | None) -> None:
        self._client = httpx.Client(
            base_url=base_url, timeout=timeout, transport=transport, follow_redirects=False,
            headers={"Accept": "application/json"},
        )  # fmt: skip

    def request(self, method: str, path: str, *, auth: tuple[str, str], params: dict | None = None, json=None) -> httpx.Response:  # noqa: A002
        self._client.cookies.clear()
        try:
            return self._client.request(method, path, auth=auth, params=params, json=json)
        except httpx.TimeoutException:
            raise ApiProblem("network", "request timed out") from None
        except httpx.HTTPError as exc:
            raise ApiProblem("network", f"could not reach the instance ({type(exc).__name__})") from None

    def get(self, path: str, *, auth: tuple[str, str], params: dict | None = None) -> httpx.Response:
        return self.request("GET", path, auth=auth, params=params)

    def patch(self, path: str, *, auth: tuple[str, str], json) -> httpx.Response:  # noqa: A002
        return self.request("PATCH", path, auth=auth, json=json)


@dataclass(frozen=True)
class _Variable:
    option_id: str
    name: str
    kind: str  # item_option_new.type
    value: str
    updated_on: datetime
    updated_by: str
    modifications: int
    linked_on: datetime  # when the option was attached to the RITM
    linked_by: str


class ServiceNowTickets:
    def __init__(
        self,
        settings: Settings,
        *,
        catalog_items: Collection[str] = DEFAULT_CATALOG_ITEMS,
        assignment_group: str = DEFAULT_ASSIGNMENT_GROUP,
        free_text_variables: Collection[str] = DEFAULT_FREE_TEXT_VARIABLES,
        transport: httpx.BaseTransport | None = None,
        write_gate: Callable[[str, str, dict], None] | None = None,
    ) -> None:
        """`write_gate(table, sys_id, body)` is called before every write and may raise to refuse it (the live tool
        uses it to allow only tickets it vetted as its own). The adapter's own field allow-list always applies."""
        self._settings = settings
        self._catalog_items = tuple(catalog_items)
        self._assignment_group = assignment_group
        self._free_text = frozenset(free_text_variables)
        self._client = _Client(settings.instance_url, settings.http_timeout_seconds, transport)
        self._agent = (settings.username, settings.password)
        self._evidence = settings.evidence_credentials
        self._write_gate = write_gate
        self.agent_user = settings.username

    # ----- Low-level reads -----

    def _rows(self, table: str, account: str, query: str, fields: str, *, limit: int | None = None,
              display_value: str = "false") -> list[dict]:  # fmt: skip
        """All rows of a query, paged. `account` is 'agent' or 'evidence'. Failures are errors, never empty."""
        auth = self._agent if account == "agent" else self._evidence
        rows: list[dict] = []
        want = limit if limit is not None else PAGE_SIZE * MAX_PAGES + 1
        for page_number in range(MAX_PAGES + 1):
            size = min(PAGE_SIZE, want - len(rows))
            if size <= 0:
                break
            try:
                page = table_get(self._client, table, auth, query=f"{query}^ORDERBYsys_id" if limit is None else query,
                                 fields=fields, limit=size, offset=len(rows), display_value=display_value)  # fmt: skip
            except ApiProblem as problem:
                raise TransportError(f"{account} account, table {table}: {problem}") from None
            rows.extend(page.rows)
            if len(page.rows) < size:
                break
        if limit is None and len(rows) > PAGE_SIZE * MAX_PAGES:
            raise TicketSourceError(f"too many rows in {table} for one ticket (more than {PAGE_SIZE * MAX_PAGES})")
        return rows

    def _in_rows(self, table: str, account: str, field: str, ids: Iterable[str], extra: str, fields: str) -> list[dict]:
        out: list[dict] = []
        for chunk in _chunks(ids):
            query = f"{field}IN{','.join(_sys_id(i, field) for i in chunk)}" + (f"^{extra}" if extra else "")
            out.extend(self._rows(table, account, query, fields))
        return out

    def _ritm(self, ref: TicketRef) -> dict:
        if not _SYS_ID.fullmatch(ref.sys_id):
            raise TicketNotFoundError("no such ticket")
        rows = self._rows(
            "sc_req_item", "agent", f"sys_id={ref.sys_id}",
            "sys_id,number,request,cat_item,requested_for,opened_by,assignment_group,state,u_ig_state,"
            "u_proposed_intent,u_intent_hash,sys_created_on,short_description,description",
        )  # fmt: skip
        if len(rows) != 1 or rows[0].get("number") != ref.number:
            raise TicketNotFoundError("no such ticket")
        return rows[0]

    def _users(self, ids: Iterable[str]) -> dict[str, dict]:
        wanted = {i for i in ids if i}
        rows = self._in_rows("sys_user", "agent", "sys_id", wanted, "", "sys_id,user_name,active,manager")
        return {r["sys_id"]: r for r in rows}

    @staticmethod
    def _user_ref(users: dict[str, dict], user_id: str, what: str) -> UserRef:
        row = users.get(user_id)
        if row is None or not row.get("user_name"):
            raise TicketSourceError(f"{what}: user not found or not readable")
        return UserRef(sys_id=row["sys_id"], user_name=row["user_name"], active=_truthy(row.get("active")))

    def _name_of(self, table: str, sys_id: str) -> str:
        if not sys_id:
            return ""
        rows = self._rows(table, "agent", f"sys_id={_sys_id(sys_id, table)}", "sys_id,name")
        return str(rows[0].get("name", "")) if rows else ""

    def _variables(self, ritm_id: str) -> list[_Variable]:
        links = self._rows("sc_item_option_mtom", "agent", f"request_item={ritm_id}",
                           "sc_item_option,sys_created_on,sys_created_by")  # fmt: skip
        if not links:
            return []
        link_of = {_sys_id(link["sc_item_option"], "option link"): link for link in links}
        options = self._in_rows("sc_item_option", "agent", "sys_id", link_of, "",
                                "sys_id,value,item_option_new,sys_updated_on,sys_updated_by,sys_mod_count")  # fmt: skip
        defs = self._in_rows("item_option_new", "agent", "sys_id", [o["item_option_new"] for o in options if o.get("item_option_new")],
                             "", "sys_id,name,type")  # fmt: skip
        by_def = {d["sys_id"]: d for d in defs}
        result: list[_Variable] = []
        for option in options:
            definition = by_def.get(option.get("item_option_new"))
            if definition is None or not definition.get("name"):
                continue  # a label or container: it holds no value
            link = link_of[option["sys_id"]]
            modifications = int(option["sys_mod_count"]) if str(option.get("sys_mod_count", "")).isdigit() else 0
            result.append(_Variable(
                option_id=option["sys_id"], name=definition["name"], kind=str(definition.get("type", "")),
                value=str(option.get("value", "")),
                updated_on=_parse_time(option["sys_updated_on"], "sc_item_option"),
                updated_by=str(option.get("sys_updated_by", "")), modifications=modifications,
                linked_on=_parse_time(link["sys_created_on"], "sc_item_option_mtom"),
                linked_by=str(link.get("sys_created_by", "")),
            ))  # fmt: skip
        names = [v.name for v in result]
        if len(names) != len(set(names)):
            raise TicketSourceError("a catalog variable appears twice on the ticket")
        return sorted(result, key=lambda v: v.name)

    def _is_free_text(self, variable: _Variable) -> bool:
        return variable.name in self._free_text or variable.kind == MULTI_LINE_TEXT

    # ----- TicketSource: reads -----

    def list_new_tickets(self, limit: int = 25) -> list[TicketRef]:
        if not isinstance(limit, int) or limit < 1 or limit > MAX_NEW_TICKETS:
            raise ValueError(f"limit must be between 1 and {MAX_NEW_TICKETS}")
        item_ids = []
        for name in self._catalog_items:
            rows = self._rows("sc_cat_item", "agent", f"name={q(name)}", "sys_id,name")
            if len(rows) != 1:
                raise TicketSourceError(f"catalog item {name!r} must exist exactly once ({len(rows)} found)")
            item_ids.append(_sys_id(rows[0]["sys_id"], "sc_cat_item"))
        groups = self._rows("sys_user_group", "agent", f"name={q(self._assignment_group)}", "sys_id,name")
        if len(groups) != 1:
            raise TicketSourceError(f"assignment group {self._assignment_group!r} must exist exactly once ({len(groups)} found)")
        group_id = _sys_id(groups[0]["sys_id"], "sys_user_group")
        query = (f"active=true^cat_itemIN{','.join(item_ids)}^assignment_group={group_id}^u_ig_stateISEMPTY"
                 "^ORDERBYsys_created_on^ORDERBYnumber")  # fmt: skip
        rows = self._rows("sc_req_item", "agent", query, "sys_id,number", limit=limit)
        return [TicketRef(sys_id=_sys_id(r["sys_id"], "sc_req_item"), number=r["number"]) for r in rows]

    def ref_for_number(self, number: str) -> TicketRef:
        """The ref of a ticket by its RITM number (a read as the agent account). Raises TicketNotFoundError."""
        if not isinstance(number, str) or not re.fullmatch(r"RITM[0-9]{7,}", number):
            raise TicketNotFoundError("no such ticket")
        rows = self._rows("sc_req_item", "agent", f"number={number}", "sys_id,number", limit=2)
        if len(rows) != 1 or rows[0].get("number") != number:
            raise TicketNotFoundError("no such ticket")
        return TicketRef(sys_id=_sys_id(rows[0]["sys_id"], "sc_req_item"), number=number)

    def get_ticket(self, ref: TicketRef) -> Ticket:
        row = self._ritm(ref)
        users = self._users([row.get("requested_for"), row.get("opened_by")])
        try:
            ig_state = parse_ig_state(row.get("u_ig_state") or None)
        except ValueError:
            raise TicketSourceError("the ticket has an unrecognised u_ig_state value") from None
        variables = self._variables(row["sys_id"])
        free_text = [v.value for v in variables if self._is_free_text(v)]
        structured = {v.name: v.value for v in variables if not self._is_free_text(v)}
        return Ticket(
            ref=TicketRef(sys_id=row["sys_id"], number=row["number"]),
            request_sys_id=_sys_id(row.get("request"), "sc_req_item.request"),
            catalog_item=self._name_of("sc_cat_item", row.get("cat_item", "")),
            requested_for=self._user_ref(users, row.get("requested_for", ""), "requested_for"),
            opened_by=self._user_ref(users, row.get("opened_by", ""), "opened_by"),
            assignment_group=self._name_of("sys_user_group", row.get("assignment_group", "")),
            ig_state=ig_state,
            created_at=_parse_time(row["sys_created_on"], "sc_req_item"),
            variables=structured,
            proposed_intent=row.get("u_proposed_intent") or None,
            intent_hash=row.get("u_intent_hash") or None,
            untrusted_text=UntrustedText(
                short_description=str(row.get("short_description", "")),
                description=str(row.get("description", "")),
                justification="\n\n".join(free_text),
            ),
        )

    def get_approval(self, ref: TicketRef) -> ApprovalEvidence:
        """Only sysapproval_approver rows and the audit trail are read. Nothing a person typed can change this."""
        row = self._ritm(ref)
        approvers = self._rows("sysapproval_approver", "agent", f"sysapproval={row['sys_id']}",
                               "sys_id,state,approver,sys_created_on")  # fmt: skip
        users = self._users([row.get("requested_for"), row.get("opened_by"), *[a.get("approver") for a in approvers]])
        managers = self._users([users[u].get("manager") for u in (row.get("requested_for"), row.get("opened_by")) if u in users])  # fmt: skip
        decisions = self._decisions(approvers)

        def manager_of(user_id: str) -> UserRef | None:
            manager_id = users.get(user_id, {}).get("manager")
            return self._user_ref(managers, manager_id, "manager") if manager_id else None

        records = []
        for approver in sorted(approvers, key=lambda a: (a.get("sys_created_on", ""), a["sys_id"])):
            state = _APPROVAL_STATES.get(str(approver.get("state")))
            if state is None:
                raise TicketSourceError("an approval record has an unrecognised state")  # fail closed
            decided = decisions.get(approver["sys_id"])
            records.append(ApprovalRecord(
                sys_id=approver["sys_id"],
                state=state,
                approver=self._user_ref(users, approver.get("approver", ""), "approver"),
                decided_at=decided[0] if decided else None,
                decided_by=decided[1] if decided else None,
            ))  # fmt: skip
        return ApprovalEvidence(
            ticket=TicketRef(sys_id=row["sys_id"], number=row["number"]),
            requester=self._user_ref(users, row.get("opened_by", ""), "opened_by"),
            requested_for=self._user_ref(users, row.get("requested_for", ""), "requested_for"),
            requester_manager=manager_of(row.get("opened_by", "")),
            requested_for_manager=manager_of(row.get("requested_for", "")),
            approvals=records,
        )

    def _decision_rows(self, approvers: list[dict]) -> dict[str, dict]:
        """For each decided approval record: the sys_audit row of the latest change INTO its current state."""
        decided = {a["sys_id"]: str(a.get("state")) for a in approvers if a.get("state") in ("approved", "rejected")}
        if not decided:
            return {}
        rows = self._in_rows("sys_audit", "evidence", "documentkey", decided,
                             "tablename=sysapproval_approver^fieldname=state", "sys_id,documentkey,newvalue,user,sys_created_on")  # fmt: skip
        latest: dict[str, dict] = {}
        for audit in sorted(rows, key=lambda r: (r["sys_created_on"], r["sys_id"])):
            if audit.get("newvalue") == decided.get(audit.get("documentkey")):
                latest[audit["documentkey"]] = audit
        return latest

    def _decisions(self, approvers: list[dict]) -> dict[str, tuple[datetime, str]]:
        return {k: (_parse_time(r["sys_created_on"], "sys_audit"), str(r.get("user", "")))
                for k, r in self._decision_rows(approvers).items()}  # fmt: skip

    def get_changes_since(self, ref: TicketRef, since: datetime) -> list[ChangeEvent]:
        if since.tzinfo is None or since.utcoffset() is None:
            raise ValueError("since must be timezone-aware")
        row = self._ritm(ref)
        ritm_id, request_id = row["sys_id"], _sys_id(row.get("request"), "sc_req_item.request")
        floor = _second(since)
        coarse = f"sys_created_on>={_format_time(floor - TIME_MARGIN)}"
        tables = {ritm_id: "sc_req_item", request_id: "sc_request"}
        events: list[ChangeEvent] = []

        def add(kind, table, record, field, at: datetime, by) -> None:
            if _second(at) >= floor:  # the exact rule: the same second counts as after
                events.append(ChangeEvent(kind=kind, table=table, record_sys_id=record, field=field, at=at, by=str(by)))

        for r in self._in_rows("sys_journal_field", "evidence", "element_id", tables, coarse,
                               "sys_id,element,element_id,sys_created_on,sys_created_by"):  # fmt: skip
            kind = _JOURNAL_KINDS.get(str(r.get("element")), ChangeKind.FIELD)
            record = _sys_id(r["element_id"], "sys_journal_field")
            add(kind, tables[record], record, r.get("element"), _parse_time(r["sys_created_on"], "sys_journal_field"), r.get("sys_created_by", ""))  # fmt: skip

        for r in self._in_rows("sys_attachment", "evidence", "table_sys_id", tables, coarse, "sys_id,sys_created_on,sys_created_by"):  # fmt: skip
            add(ChangeKind.ATTACHMENT, "sys_attachment", r["sys_id"], None, _parse_time(r["sys_created_on"], "sys_attachment"), r.get("sys_created_by", ""))  # fmt: skip

        # Deleted attachments: sys_audit_delete is global, so it is filtered by time and matched to this ticket by
        # the table_sys_id inside the stored record (the only part of the payload that is read).
        for r in self._rows("sys_audit_delete", "evidence", f"tablename=sys_attachment^{coarse}",
                            "sys_id,documentkey,payload,sys_created_on,sys_created_by"):  # fmt: skip
            match = _DELETED_TABLE_SYS_ID.search(str(r.get("payload", "")))
            if match and match.group(1) in tables:
                add(ChangeKind.ATTACHMENT_DELETED, "sys_attachment", r["documentkey"], None, _parse_time(r["sys_created_on"], "sys_audit_delete"), r.get("sys_created_by", ""))  # fmt: skip

        for r in self._in_rows("sys_audit", "evidence", "documentkey", tables, f"tablenameINsc_req_item,sc_request^{coarse}",
                               "sys_id,tablename,documentkey,fieldname,user,sys_created_on"):  # fmt: skip
            add(ChangeKind.FIELD, str(r["tablename"]), r["documentkey"], r.get("fieldname"), _parse_time(r["sys_created_on"], "sys_audit"), r.get("user", ""))  # fmt: skip

        self._variable_events(ritm_id, coarse, add)
        self._approval_events(ritm_id, coarse, add)

        unique = {(e.kind, e.table, e.record_sys_id, e.field, e.at, e.by): e for e in events}
        # A row-level fallback event (no field name) adds nothing when an audit row already names the change.
        named = {(e.kind, e.table, e.record_sys_id, _second(e.at), e.by) for e in unique.values() if e.field}
        unique = {k: e for k, e in unique.items()
                  if e.field or (e.kind, e.table, e.record_sys_id, _second(e.at), e.by) not in named}  # fmt: skip
        return sorted(unique.values(), key=lambda e: (e.at, e.kind.value, e.table, e.record_sys_id, e.field or ""))

    def _variable_events(self, ritm_id: str, coarse: str, add) -> None:
        variables = self._variables(ritm_id)
        by_option = {v.option_id: v for v in variables}
        for v in variables:  # attached to the ticket later, or edited without an audit row
            add(ChangeKind.VARIABLE, "sc_item_option", v.option_id, v.name, v.linked_on, v.linked_by)
            if v.modifications > 0:
                add(ChangeKind.VARIABLE, "sc_item_option", v.option_id, v.name, v.updated_on, v.updated_by)
        for r in self._in_rows("sys_audit", "evidence", "documentkey", by_option, f"tablename=sc_item_option^{coarse}",
                               "sys_id,documentkey,fieldname,user,sys_created_on"):  # fmt: skip
            add(ChangeKind.VARIABLE, "sc_item_option", r["documentkey"], by_option[r["documentkey"]].name,
                _parse_time(r["sys_created_on"], "sys_audit"), r.get("user", ""))  # fmt: skip

    def _approval_events(self, ritm_id: str, coarse: str, add) -> None:
        approvers = self._rows("sysapproval_approver", "agent", f"sysapproval={ritm_id}",
                               "sys_id,state,sys_created_on,sys_created_by,sys_updated_on,sys_updated_by,sys_mod_count")  # fmt: skip
        decisions = self._decision_rows(approvers)
        decision_rows = {r["sys_id"] for r in decisions.values()}  # the decision itself is not a change
        for a in approvers:
            add(ChangeKind.APPROVAL, "sysapproval_approver", a["sys_id"], None, _parse_time(a["sys_created_on"], "sysapproval_approver"), a.get("sys_created_by", ""))  # fmt: skip
            if str(a.get("sys_mod_count", "0")).isdigit() and int(a.get("sys_mod_count", "0")) > 0:
                updated = _parse_time(a["sys_updated_on"], "sysapproval_approver")
                decision = decisions.get(a["sys_id"])
                if decision is not None and _second(updated) == _second(_parse_time(decision["sys_created_on"], "sys_audit")):
                    continue  # that update is the decision (its audit row is excluded above), not a later edit
                add(ChangeKind.APPROVAL, "sysapproval_approver", a["sys_id"], None, updated, a.get("sys_updated_by", ""))  # fmt: skip
        for r in self._in_rows("sys_audit", "evidence", "documentkey", [a["sys_id"] for a in approvers],
                               f"tablename=sysapproval_approver^{coarse}",
                               "sys_id,documentkey,fieldname,user,sys_created_on"):  # fmt: skip
            if r["sys_id"] not in decision_rows:
                add(ChangeKind.APPROVAL, "sysapproval_approver", r["documentkey"], r.get("fieldname"), _parse_time(r["sys_created_on"], "sys_audit"), r.get("user", ""))  # fmt: skip

    # ----- TicketSource: writes (Session 4c; the agent account only) -----

    @staticmethod
    def _ref_of(ticket: TicketRef | Ticket) -> TicketRef:
        return ticket.ref if isinstance(ticket, Ticket) else ticket

    def _ritm_for_write(self, ref: TicketRef) -> dict:
        """The ticket's identity and state, and nothing a person typed: a write path never reads ticket text."""
        if not _SYS_ID.fullmatch(ref.sys_id):
            raise TicketNotFoundError("no such ticket")
        rows = self._rows(WRITE_TABLE, "agent", f"sys_id={ref.sys_id}", "sys_id,number,u_ig_state,state,u_proposed_intent")
        if len(rows) != 1 or rows[0].get("number") != ref.number:
            raise TicketNotFoundError("no such ticket")
        return rows[0]

    def _patch(self, sys_id: str, body: dict, *, allowed: frozenset = AGENT_WRITE_FIELDS) -> None:
        """The one place a write leaves this class. Agent credentials, one table, a fixed set of fields: either the
        agent's own fields (the default) or the intent field alone (propose_intent), never a mix."""
        if allowed not in (AGENT_WRITE_FIELDS, INTENT_FIELD) or not body or not set(body) <= allowed:
            raise TicketSourceError("refusing to write a field that is not one of the agent's own")
        sys_id = _sys_id(sys_id, "write target")
        if self._write_gate is not None:
            self._write_gate(WRITE_TABLE, sys_id, dict(body))
        try:
            response = self._client.patch(f"/api/now/table/{WRITE_TABLE}/{sys_id}", auth=self._agent, json=body)
        except ApiProblem as problem:
            raise TransportError(f"agent account, write to {WRITE_TABLE}: {problem}") from None
        if response.status_code in (401, 403):
            raise TransportError(f"agent account, write to {WRITE_TABLE}: access denied ({response.status_code})")
        if response.status_code == 404:
            raise TicketNotFoundError("no such ticket")
        if response.status_code >= 400:
            text = error_text(response)
            raise TransportError(f"agent account, write to {WRITE_TABLE}: HTTP {response.status_code}" + (f": {text}" if text else ""))

    def _verify(self, sys_id: str, expected: dict[str, str]) -> None:
        """Read the record back: what is stored must be what was written, or the write is reported as failed."""
        rows = self._rows(WRITE_TABLE, "agent", f"sys_id={sys_id}", ",".join(expected))
        if len(rows) != 1:
            raise TicketSourceError("read-back failed: the ticket could not be read after the write")
        for name, value in expected.items():
            if str(rows[0].get(name, "")) != value:
                raise TicketSourceError(f"read-back mismatch on {name}: the stored value differs from what was written")

    def _journal_text(self, sys_id: str) -> str:
        """The work-notes journal as display text (a journal field only reads back with display values)."""
        rows = self._rows(WRITE_TABLE, "agent", f"sys_id={sys_id}", "work_notes", display_value="true")
        return str(rows[0].get("work_notes", "")) if rows else ""

    @staticmethod
    def _check_text(text: str) -> None:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text must be a non-empty string")
        if len(text.encode("utf-8")) > MAX_FIELD_BYTES:
            raise ValueError("text is too large")

    def set_state(self, ref: TicketRef, state: IGState, *, rejected: bool = False) -> None:
        """Set u_ig_state and the mapped RITM state, only along the transitions MockTickets allows."""
        if not isinstance(state, IGState):
            raise ValueError("state must be an IGState")
        row = self._ritm_for_write(ref)
        try:
            current = parse_ig_state(row.get("u_ig_state") or None)
        except ValueError:
            raise TicketSourceError("the ticket has an unrecognised u_ig_state value") from None
        if not can_transition(current, state):
            raise InvalidTransitionError("transition not allowed")
        body = {"u_ig_state": state.value, "state": str(int(ritm_state_for(state, rejected=rejected)))}
        self._patch(ref.sys_id, body)
        self._verify(ref.sys_id, body)

    def write_intent_hash(self, ref: TicketRef, intent_hash: str) -> None:
        """The on-ticket hash is DISPLAY ONLY. Nothing may treat it as authoritative: the binding record kept by
        IntentGuard is the trust root (plan, section 4)."""
        if not isinstance(intent_hash, str) or not re.fullmatch(INTENT_HASH_PATTERN, intent_hash):
            raise ValueError("intent hash must be 64 lowercase hex characters")
        self._ritm_for_write(ref)
        body = {"u_intent_hash": intent_hash}
        self._patch(ref.sys_id, body)
        self._verify(ref.sys_id, body)

    def add_work_note(self, ref: TicketRef, text: str) -> None:
        """An internal work note. The body carries only `work_notes`; there is no code path to a customer-visible
        comment. The text is IntentGuard's own (a verdict, a reason): it is never read from the ticket here."""
        self._check_text(text)
        self._ritm_for_write(ref)
        before = " ".join(self._journal_text(ref.sys_id).split())
        wanted = " ".join(text.split())
        self._patch(ref.sys_id, {"work_notes": text})
        after = " ".join(self._journal_text(ref.sys_id).split())
        if after.count(wanted) <= before.count(wanted):
            raise TicketSourceError("read-back mismatch on work_notes: the new note is not in the journal")

    def _refuse_if_intent_exists(self, row: dict) -> None:
        """The intent is written exactly once, before any approval. Both facts are read as the agent: the field itself,
        and the approval records of the ticket (any state: even a pending one means someone may already be reading)."""
        if str(row.get("u_proposed_intent") or "").strip():
            raise IntentAlreadyWrittenError("the intent is already written: it may be written once, before any approval")
        if self._rows("sysapproval_approver", "agent", f"sysapproval={row['sys_id']}", "sys_id"):
            raise IntentAlreadyWrittenError("an approval record exists: the intent may be written once, before any approval")

    def propose_intent(self, ticket: TicketRef | Ticket, intent: Intent) -> None:
        """Write ONLY u_proposed_intent: the canonical JSON of a validated Intent that names this ticket, as the
        agent, with read-back. Exactly once: refused if the field is already non-empty or an approval record exists
        in any state (IntentAlreadyWrittenError)."""
        ref = self._ref_of(ticket)
        text = intent_text_for(ref, intent)
        row = self._ritm_for_write(ref)
        self._refuse_if_intent_exists(row)
        body = {"u_proposed_intent": text}
        self._patch(ref.sys_id, body, allowed=INTENT_FIELD)
        self._verify(ref.sys_id, body)

    def write_proposed_intent(self, ref: TicketRef, intent_json: str) -> None:
        raise NotImplementedError("use propose_intent: it writes only a validated Intent, exactly once, before any approval")

    # Names used by the task description; the same methods as the protocol's set_state and add_work_note.
    def set_ig_state(self, ticket: TicketRef | Ticket, state: IGState, *, rejected: bool = False) -> None:
        self.set_state(self._ref_of(ticket), state, rejected=rejected)

    def post_result(self, ticket: TicketRef | Ticket, text: str) -> None:
        self.add_work_note(self._ref_of(ticket), text)
