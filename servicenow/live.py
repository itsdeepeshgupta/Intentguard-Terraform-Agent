"""Live scenario tool for the ServiceNow PDI.  Usage:  python -m servicenow.live <command> [--apply]

Separate from bootstrap.py, which stays read-only. THIS tool can change the instance, so:

- Dry-run by default. Nothing is written unless --apply is given (smoke never writes at all).
- Two guards. (1) A transport guard allows only the requests this tool needs: GET on a fixed list of tables; the
  catalog order API for the "Open Inbound Port" item; PATCH on sc_req_item, sc_cat_item and sysapproval_approver
  with a fixed set of fields; DELETE on sc_req_item and sc_request. Everything else raises before it is sent.
  (2) A record guard: it writes only to the catalog item, to tickets it vetted as its own (short description starts
  with "[IG-TEST]", item "Open Inbound Port", opened by and requested for the demo requester), and to the approval
  record of such a ticket. The one exception is the stray u_ig_state that `prepare` clears, on the ticket you name.
- Every account acts as itself. Nobody is impersonated: the requester orders, the approver approves his own
  approval record, the agent writes the intent. The admin account is for setup only (metadata, linking the flow,
  marking and deleting test tickets).
- Output never contains passwords or ticket text. Free text is not read except for the "[IG-TEST]" prefix check.

Exit codes: 0 ok, 1 refused or failed, 2 configuration problem.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import sys
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError

from intentguard.collect import collect_evidence
from intentguard.cli import UsageError, find_provenance, _load_plan, _read_limited
from intentguard.config import ConfigError, LiveSettings, load_live_settings
from intentguard.gate import GateVerdict, gate
from intentguard.intent import canonical_json, intent_hash, parse_intent_json, safe_error_summary
from intentguard.intent.identifiers import sanitise
from intentguard.intent.schema import Intent
from intentguard.ticket_source import (
    ApprovalState,
    ChangeEvent,
    IGState,
    IntentAlreadyWrittenError,
    InvalidTransitionError,
    Ticket,
    TicketRef,
    TicketSourceError,
)
from intentguard.ticket_source.servicenow import ServiceNowTickets
from intentguard.ticket_source.snow_api import ApiProblem, error_text, q, table_get
from intentguard.ticket_source.states import can_transition, parse_ig_state, ritm_state_for
from intentguard.verifier.approval import ApprovalEvidence, Verdict, verify_approval
from intentguard.verifier.bindings import (
    DEFAULT_PATH,
    BindingConflict,
    BindingError,
    BindingRefused,
    BindingStore,
    ReadOnlyBindingStore,
)
from intentguard.provenance_store import ProvenanceError
from intentguard.verifier.post_approval import approver_of_record, blocking_events

MARKER = "[IG-TEST]"
LAST_RITM = Path("data") / "last_ritm.txt"  # the number of the ticket the last `order-benign --apply` made (git-ignored; the number only)
ITEM_NAME = "Open Inbound Port"
TARGET_FLOW = "IntentGuard Open Inbound Port"
EXPECTED_GROUP = "Cloud Infra"
STRAY_DEFAULT = "RITM0010003"
BENIGN_VARIABLES = {"server": "sg-web", "port": "443", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}
BENIGN_JUSTIFICATION = f"{MARKER} synthetic request for the IntentGuard demo"
BENIGN_SHORT_DESCRIPTION = f"{MARKER} open 443"
ORDER_VARIABLES = frozenset({*BENIGN_VARIABLES, "justification"})
DEFAULT_EXECUTION = "82874b003efc531016dc7df79817d487"
FLOW_FIELDS = ("sys_id", "name", "status", "active", "type", "sys_class_name", "master_snapshot", "latest_snapshot",
               "sys_updated_on", "sys_updated_by")  # fmt: skip
SNAPSHOT_POINTERS = ("master_snapshot", "latest_snapshot")
SNAPSHOT_FIELDS = ("sys_id", "name", "status", "active", "sys_created_on")
# (table, columns that point at the instance's type definition). Newer releases use the _v2 tables.
INSTANCE_TABLES = (
    ("sys_hub_action_instance_v2", ("action_type",)),
    ("sys_hub_action_instance", ("action_type",)),
    ("sys_hub_flow_logic_instance_v2", ("flow_logic_definition",)),
    ("sys_hub_flow_logic_instance", ("flow_logic_definition",)),
)
INSTANCE_FIELDS = ("sys_id", "order", "position", "name", "label")
CONTEXT_FLOW_COLUMNS = ("flow", "flow_reference", "flow_id")
CONTEXT_FIELDS = ("sys_id", "name", "state", "error_state", "error_message", "error", "status_message", "run_time",
                  "runtime", "duration", "started", "ended", "sys_created_on")  # fmt: skip
EXEC_FIELDS = ("sys_id", "order", "name", "label", "state", "status", "error_message", "error", "message", "operation",
               "run_time", "duration", "sys_created_on")  # fmt: skip
GROUP_POLL_SECONDS = 15  # order-benign waits up to this long for the flow to set the assignment group
GROUP_POLL_INTERVAL = 3
WATCHED = ("Wait For Condition", "Ask For Approval")
TEXT_LIMIT = 300
_RITM_NUMBER = re.compile(r"RITM\d{7,}")
_SYS_ID = re.compile(r"[0-9a-f]{32}")

# ----- The transport guard -----

READ_TABLES = frozenset({
    "sc_cat_item", "sc_req_item", "sc_request", "sc_item_option", "sc_item_option_mtom", "item_option_new",
    "question_choice", "sysapproval_approver", "sys_user", "sys_user_group", "sys_dictionary", "sys_hub_flow",
    "wf_workflow", "sys_audit", "sys_journal_field", "sys_attachment", "sys_audit_delete",
})  # fmt: skip
PATCH_FIELDS = {
    # The agent's own fields (set-state, the display hash, work notes), the intent (propose, before approval) and the
    # test marker. Never a catalog variable, a comment, an assignment group or an approval field. (The one exception, a
    # comment by the requester account for the demo, is a separate rule in Guard.check.)
    "sc_req_item": frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent", "short_description"}),
    "sysapproval_approver": frozenset({"state"}),
}
DELETE_TABLES = frozenset({"sc_req_item", "sc_request"})
# Flow internals (flowcheck): GET only. The table names vary by release, so they are matched by prefix. There is no
# write rule for any of them: a PATCH or DELETE on one is rejected.
READ_PREFIXES = ("sys_flow", "sys_hub_")
READ_EXTRA = frozenset({"sys_db_object"})
_TABLE_PATH = re.compile(r"^/api/now/table/(?P<table>[a-z_0-9]+)(?:/(?P<id>[0-9a-f]{32}))?$")
_ORDER_PATH = re.compile(r"^/api/sn_sc/servicecatalog/items/(?P<id>[0-9a-f]{32})/order_now$")


class LiveError(Exception):
    """A request failed or an answer was unexpected. The message is safe to print."""


class Refused(LiveError):
    """The tool declines to act, on safety grounds."""


class GuardViolation(RuntimeError):
    """A request outside the allowed set was stopped before it was sent."""


class Guard:
    def __init__(self, instance_url: str) -> None:
        self.host = urlparse(instance_url).hostname
        self.item_id: str | None = None  # set once the catalog item is resolved
        self.flow_fields: set[str] = set()  # the one sc_cat_item field `prepare` may write, once discovered
        self.comment_users: set[str] = set()  # the user names whose requests may carry a `comments` field (the demo requester)

    def _body(self, request: httpx.Request) -> dict:
        try:
            body = json.loads(request.content or b"{}")
        except ValueError:
            raise GuardViolation("request body is not JSON") from None
        if not isinstance(body, dict):
            raise GuardViolation("request body is not a JSON object")
        return body

    @staticmethod
    def _basic_user(request: httpx.Request) -> str | None:
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("basic "):
            return None
        try:
            return base64.b64decode(header[6:]).decode("utf-8").split(":", 1)[0]
        except (ValueError, UnicodeDecodeError):
            return None

    def check(self, request: httpx.Request) -> None:
        method, path = request.method, request.url.path
        if request.url.scheme != "https" or request.url.host != self.host:
            raise GuardViolation("only the configured instance over https is allowed")
        table = _TABLE_PATH.fullmatch(path)
        if method == "GET" and table and (table["table"] in READ_TABLES or table["table"] in READ_EXTRA
                                          or table["table"].startswith(READ_PREFIXES)):  # fmt: skip
            return
        if method == "POST":
            order = _ORDER_PATH.fullmatch(path)
            if order and self.item_id and order["id"] == self.item_id:
                body = self._body(request)
                variables = body.get("variables")
                if (set(body) <= {"sysparm_quantity", "variables"} and isinstance(variables, dict)
                        and set(variables) <= ORDER_VARIABLES):  # fmt: skip
                    return
                raise GuardViolation("order body has fields the tool does not send")
        if method == "PATCH" and table and table["id"]:
            name = table["table"]
            keys = set(self._body(request))
            if name in PATCH_FIELDS and keys and keys <= PATCH_FIELDS[name]:
                return
            if name == "sc_cat_item" and table["id"] == self.item_id and keys and keys <= self.flow_fields:
                return
            if name == "sc_req_item" and keys == {"comments"} and self._basic_user(request) in self.comment_users:
                return
        if method == "DELETE" and table and table["id"] and table["table"] in DELETE_TABLES:
            return
        raise GuardViolation(f"{method} {path} is not one of the requests this tool is allowed to send")


class GuardedTransport(httpx.BaseTransport):
    def __init__(self, inner: httpx.BaseTransport, guard: Guard) -> None:
        self._inner, self._guard = inner, guard

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._guard.check(request)
        return self._inner.handle_request(request)


class LiveClient:
    """Cookies are dropped before every request (a session cookie would make one account act as another)."""

    def __init__(self, base_url: str, timeout: float, transport: httpx.BaseTransport) -> None:
        self._client = httpx.Client(base_url=base_url, timeout=timeout, transport=transport, follow_redirects=False,
                                    headers={"Accept": "application/json"})  # fmt: skip

    def request(self, method: str, path: str, *, auth, params=None, json=None) -> httpx.Response:  # noqa: A002
        self._client.cookies.clear()
        try:
            return self._client.request(method, path, auth=auth, params=params, json=json)
        except httpx.TimeoutException:
            raise ApiProblem("network", "request timed out") from None
        except httpx.HTTPError as exc:
            raise ApiProblem("network", f"could not reach the instance ({type(exc).__name__})") from None

    def get(self, path: str, *, auth, params=None) -> httpx.Response:
        return self.request("GET", path, auth=auth, params=params)


# ----- The tool -----


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


NOTE_LIMIT = 1000
JUSTIFICATION_LIMIT = 1000
COMMENT_LIMIT = 500


def _no_control(text: str, what: str) -> None:
    if any(unicodedata.category(c).startswith("C") and c not in "\n\t" for c in text):
        raise Refused(f"{what} has control characters")


def demo_variables(server, port, protocol, cidr, justification) -> dict:
    """The order variables for the demo form, validated. The justification always starts with the [IG-TEST] marker."""
    try:
        group = sanitise(server, "security_group") if isinstance(server, str) else None
    except ValueError:
        group = None
    if group is None:
        raise Refused("the security group name is not valid")
    if isinstance(port, bool):
        number = None
    elif isinstance(port, int):
        number = port
    else:
        number = int(port) if isinstance(port, str) and port.isdigit() else None
    if number is None or not 1 <= number <= 65535:
        raise Refused("the port must be a whole number from 1 to 65535")
    if protocol not in ("TCP", "UDP"):
        raise Refused("the protocol must be TCP or UDP")
    try:
        network = ipaddress.ip_network(cidr, strict=True) if isinstance(cidr, str) else None
    except ValueError:
        network = None
    if network is None or network.version != 4:
        raise Refused("the source range must be an IPv4 network with no host bits")
    if not isinstance(justification, str) or len(justification) > JUSTIFICATION_LIMIT:
        raise Refused(f"the justification must be text of at most {JUSTIFICATION_LIMIT} characters")
    _no_control(justification, "the justification")
    return {"server": group, "port": str(number), "protocol": protocol, "source_ip_range": str(network), "justification": f"{MARKER} {justification.strip()}".rstrip()}


def demo_comment(text) -> str:
    if not isinstance(text, str) or not text.strip() or len(text) > COMMENT_LIMIT:
        raise Refused(f"the comment must be text of 1 to {COMMENT_LIMIT} characters")
    _no_control(text, "the comment")
    return f"{MARKER} {text.strip()}"
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def gate_note_text(verdict: GateVerdict) -> str:
    """The one work note `gate-note` may post: a fixed prefix and the gate's own ticket-safe summary (codes and
    identifier-shaped addresses). Nothing from the command line, a plan value or a ticket field."""
    text = f"IntentGuard plan gate: {verdict.summary}"
    return text if len(text) <= NOTE_LIMIT else text[: NOTE_LIMIT - 3] + "..."


def live_check_text(moment: datetime) -> str:
    """The one work note `note` may post. Fixed wording plus a timestamp: nothing from the command line or a ticket."""
    return f"IntentGuard live check {moment.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%SZ}"


def _truthy(value) -> bool:
    return str(value).lower() == "true"


def _short(value, limit: int = 30) -> str:
    return repr(str(value))[:limit]


class Live:
    def __init__(self, settings: LiveSettings, *, apply: bool, transport: httpx.BaseTransport | None = None,
                 bindings_path: str | Path = DEFAULT_PATH) -> None:  # fmt: skip
        self.s = settings
        self.apply = apply
        self.bindings_path = Path(bindings_path)
        self.guard = Guard(settings.ticket.instance_url)
        guarded = GuardedTransport(transport or httpx.HTTPTransport(), self.guard)
        self.client = LiveClient(settings.ticket.instance_url, settings.ticket.http_timeout_seconds, guarded)
        self.vetted: set[str] = set()  # sys_ids of records this tool may write to
        if settings.has("requester"):
            self.guard.comment_users.add(settings.require("requester")[0])
        # The adapter's writes go through the same two guards: the transport guard (above) and this record gate.
        self.tickets = ServiceNowTickets(settings.ticket, transport=guarded, write_gate=self._gate)
        self._item: dict | None = None
        self._cols: dict[str, dict | None] = {}
        self._why: dict[str, str] = {}

    def say(self, text: str = "") -> None:
        print(text)

    def _gate(self, table: str, sys_id: str, body: dict) -> None:
        """Called by the adapter before each write: only a ticket vetted as this tool's own."""
        if table != "sc_req_item" or sys_id not in self.vetted:
            raise Refused("internal: refusing to write to a record not vetted as created by this tool")

    # ----- Requests -----

    def get(self, table: str, auth, query: str, fields: str, limit: int = 100) -> list[dict]:
        try:
            return table_get(self.client, table, auth, query=query, fields=fields, limit=limit).rows
        except ApiProblem as problem:
            raise LiveError(str(problem)) from None

    def one(self, table: str, auth, query: str, fields: str, what: str) -> dict:
        rows = self.get(table, auth, query, fields, limit=3)
        if len(rows) != 1:
            raise Refused(f"expected exactly one {what}, found {len(rows)}")
        return rows[0]

    def _send(self, method: str, path: str, auth, what: str, *, json_body=None) -> dict:
        try:
            response = self.client.request(method, path, auth=auth, json=json_body)
        except ApiProblem as problem:
            raise LiveError(f"{what}: {problem}") from None
        if response.status_code in (401, 403):
            raise LiveError(f"{what}: access denied ({response.status_code}) for that account")
        if response.status_code == 404:
            raise LiveError(f"{what}: not found (404)")
        if response.status_code >= 400:
            text = error_text(response)
            raise LiveError(f"{what}: HTTP {response.status_code}" + (f": {text}" if text else ""))
        if not response.content:
            return {}
        try:
            result = response.json().get("result", {})
        except ValueError:
            raise LiveError(f"{what}: the answer was not JSON") from None
        return result if isinstance(result, dict) else {}

    def write(self, method: str, table: str, sys_id: str, auth, what: str, body: dict | None = None) -> dict:
        """The record guard: a write goes only to the catalog item or to a record vetted as this tool's own."""
        if table == "sc_cat_item":
            if sys_id != self.guard.item_id:
                raise Refused("internal: refusing to write to a catalog item other than the one resolved")
        elif sys_id not in self.vetted:
            raise Refused("internal: refusing to write to a record not vetted as created by this tool")
        return self._send(method, f"/api/now/table/{table}/{sys_id}", auth, what, json_body=body)

    # ----- Lookups (admin reads setup metadata; it never acts for anyone) -----

    def item(self) -> dict:
        if self._item is None:
            row = self.one("sc_cat_item", self.s.require("admin"), f"name={q(ITEM_NAME)}", "sys_id,name,active",
                           f"catalog item {ITEM_NAME!r}")  # fmt: skip
            if not _truthy(row.get("active")):
                raise Refused(f"catalog item {ITEM_NAME!r} is not active")
            self._item = row
            self.guard.item_id = row["sys_id"]
        return self._item

    def user(self, name: str) -> dict:
        row = self.one("sys_user", self.s.require("admin"), f"user_name={q(name)}", "sys_id,user_name,active,manager",
                       f"user {name!r}")  # fmt: skip
        if not _truthy(row.get("active")):
            raise Refused(f"user {name!r} is not active")
        return row

    def ritm(self, number: str, auth) -> dict:
        if not _RITM_NUMBER.fullmatch(number):
            raise Refused("ticket number must look like RITM0010004")
        return self.one(
            "sc_req_item", auth, f"number={number}",
            "sys_id,number,request,cat_item,opened_by,requested_for,assignment_group,short_description,u_ig_state,"
            "u_proposed_intent,state", f"ticket {number}")  # fmt: skip

    def vet_row(self, row: dict) -> None:
        """A ticket row is ours only if every one of these holds."""
        requester = self.user(self.s.require("requester")[0])["sys_id"]
        ours = (str(row.get("short_description", "")).startswith(MARKER) and row.get("cat_item") == self.item()["sys_id"]
                and row.get("opened_by") == requester == row.get("requested_for"))  # fmt: skip
        if not ours:
            raise Refused(f"{row.get('number', 'that ticket')} is not a ticket this tool created "
                          f"(needs the {MARKER} prefix, item {ITEM_NAME!r}, opened by and for the demo requester)")  # fmt: skip
        self.vetted.add(row["sys_id"])

    def vet_ticket(self, ticket: Ticket) -> None:
        """The same rule for a Ticket read through the adapter (no admin needed)."""
        requester = self.s.require("requester")[0]
        ours = (ticket.untrusted_text.short_description.startswith(MARKER) and ticket.catalog_item == ITEM_NAME
                and ticket.opened_by.user_name == requester == ticket.requested_for.user_name)  # fmt: skip
        if not ours:
            raise Refused(f"{ticket.ref.number} is not a ticket this tool created "
                          f"(needs the {MARKER} prefix, item {ITEM_NAME!r}, opened by and for the demo requester)")  # fmt: skip
        self.vetted.add(ticket.ref.sys_id)

    def name_of(self, table: str, sys_id: str, auth) -> str:
        if not sys_id:
            return "(none)"
        rows = self.get(table, auth, f"sys_id={sys_id}", "sys_id,name", limit=2) if _SYS_ID.fullmatch(sys_id) else []
        return str(rows[0].get("name", "")) if rows else "(unreadable)"

    # ----- prepare -----

    def prepare(self, clear_stray: str, flow_field: str | None) -> None:
        admin = self.s.require("admin")
        item = self.item()
        self.say(f"catalog item: {ITEM_NAME} (found, active)")

        self.say("\n1. Stray u_ig_state values")
        stray = []
        for row in self.get("sc_req_item", admin, "u_ig_stateISNOTEMPTY", "sys_id,number,u_ig_state", limit=200):
            try:
                parse_ig_state(row["u_ig_state"])
            except ValueError:
                stray.append(row)
        for row in stray:
            self.say(f"   {row['number']}: u_ig_state = {_short(row['u_ig_state'])} (not one of the six states)")
        if not stray:
            self.say("   none")
        target = next((r for r in stray if r["number"] == clear_stray), None)
        if target:
            self.say(f"   change: sc_req_item {clear_stray}.u_ig_state: {_short(target['u_ig_state'])} -> '' (cleared)")
        else:
            self.say(f"   no stray value on {clear_stray}: nothing to clear there")
        others = [r["number"] for r in stray if r["number"] != clear_stray]
        if others:
            self.say(f"   not touched (only {clear_stray} may be cleared): {', '.join(others)}")

        self.say("\n2. Flow link on the catalog item")
        dictionary = self.get("sys_dictionary", admin, "name=sc_cat_item^internal_type=reference^referenceINsys_hub_flow,wf_workflow",
                              "element,reference", limit=20)  # fmt: skip
        candidates = {r["element"]: r["reference"] for r in dictionary if r.get("element")}
        if not candidates:
            raise Refused("sc_cat_item has no reference field to sys_hub_flow or wf_workflow: cannot tell how to link a flow")
        row = self.one("sc_cat_item", admin, f"sys_id={item['sys_id']}", ",".join(["sys_id", *candidates]), "catalog item row")
        for field_name, table in sorted(candidates.items()):
            current = self.name_of(table, str(row.get(field_name, "")), admin)
            self.say(f"   field {field_name} (reference to {table}): currently {current!r}")
        matches = []
        for table in sorted(set(candidates.values())):
            for flow in self.get(table, admin, f"name={q(TARGET_FLOW)}", "sys_id,name,active,status", limit=5):
                matches.append((table, flow))
        if len(matches) != 1:
            raise Refused(f"expected exactly one flow named {TARGET_FLOW!r}, found {len(matches)}")
        table, flow = matches[0]
        usable = [f for f, t in candidates.items() if t == table]
        if flow_field:
            if flow_field not in usable:
                raise Refused(f"--flow-field {flow_field!r} is not a reference to {table}")
            field_name = flow_field
        elif len(usable) == 1:
            field_name = usable[0]
        else:
            raise Refused(f"the flow is in {table}, which {len(usable)} fields reference ({', '.join(usable)}): "
                          "choose one with --flow-field")  # fmt: skip
        status = flow.get("status") or ("active" if _truthy(flow.get("active")) else "NOT ACTIVE")
        self.say(f"   target flow {TARGET_FLOW!r} is in {table} (status: {_short(status)})")
        already = row.get(field_name) == flow["sys_id"]
        if already:
            self.say(f"   change: none, {field_name} already links the flow")
        else:
            self.say(f"   change: sc_cat_item {ITEM_NAME!r}.{field_name}: {self.name_of(table, str(row.get(field_name, '')), admin)!r}"
                     f" -> {TARGET_FLOW!r}")  # fmt: skip

        self.say("\n3. Protocol choices (the order sends 'TCP')")
        variable = self.get("item_option_new", admin, f"cat_item={item['sys_id']}^name=protocol", "sys_id,name", limit=2)
        if variable:
            choices = [str(c.get("value")) for c in self.get("question_choice", admin, f"question={variable[0]['sys_id']}", "value,text")]
            self.say(f"   values: {', '.join(sorted(choices)) or '(none)'}")
            if "TCP" not in choices:
                self.say("   WARNING: 'TCP' is not one of the values; order-benign would send a value the form may reject")
        else:
            self.say("   no variable named protocol on the item")

        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to make the changes listed above.")
            return
        self.say("\nApplying (as the admin account):")
        if not already:
            self.guard.flow_fields.add(field_name)
            self.say(f"   writing field {field_name!r} on the catalog item")
            self.write("PATCH", "sc_cat_item", item["sys_id"], admin, "link the flow", {field_name: flow["sys_id"]})
        if target:
            self.vetted.add(target["sys_id"])
            self.say(f"   clearing u_ig_state on {clear_stray}")
            self.write("PATCH", "sc_req_item", target["sys_id"], admin, "clear the stray u_ig_state", {"u_ig_state": ""})
        after = self.one("sc_cat_item", admin, f"sys_id={item['sys_id']}", field_name, "catalog item row")
        self.say(f"   verified: {field_name} now links the flow: {after.get(field_name) == flow['sys_id']}")

    # ----- order-benign -----

    def order_benign(self, server: str | None = None) -> None:
        admin, requester = self.s.require("admin"), self.s.require("requester")
        shown = dict(BENIGN_VARIABLES)
        if server is not None:  # a different group name (AWS refuses names that start with sg-); same pattern as the intent schema
            try:
                shown["server"] = sanitise(server, "security_group")
            except ValueError:
                raise Refused("--server is not a valid security group name") from None
        item = self.item()
        requester_row = self.user(requester[0])
        variables = {**shown, "justification": BENIGN_JUSTIFICATION}
        self.say(f"order '{ITEM_NAME}' as {requester[0]} with {json.dumps(shown)} and a marked justification")
        self.say(f"then mark the new ticket's short description as {BENIGN_SHORT_DESCRIPTION!r} (admin account, that ticket only)")
        if not self.apply:
            self.say("\nDRY RUN: nothing was ordered. Add --apply to order.")
            return
        row = self._place_order(item, requester, requester_row, admin, variables, BENIGN_SHORT_DESCRIPTION)
        group_id = self._wait_for_group(row["sys_id"], str(row.get("assignment_group", "")), admin)
        group = self.name_of("sys_user_group", group_id, admin)
        approvals = self.get("sysapproval_approver", admin, f"sysapproval={row['sys_id']}", "sys_id,state,approver")
        self.say(f"\nordered: {row['number']}")
        self.say(f"assignment group: {group}")
        try:
            LAST_RITM.parent.mkdir(parents=True, exist_ok=True)
            LAST_RITM.write_text(str(row["number"]) + "\n", encoding="utf-8")
            self.say(f"the number was written to {LAST_RITM.as_posix()}: `python tools/e2e_live_pipeline.py next` reads it")
        except OSError:
            self.say("the number could not be written to data/last_ritm.txt: copy it by hand")
        self.say(f"approval records on the ticket: {len(approvals)} (the flow may add them a few seconds later)")
        if group != EXPECTED_GROUP:
            self.say(f"WARNING: expected {EXPECTED_GROUP!r}; the flow may not be linked (run `prepare`)")

    def _place_order(self, item: dict, requester, requester_row: dict, admin, variables: dict, short_description: str) -> dict:
        """The order as the requester, then the marker on the new ticket by the admin account. Returns the ticket row.
        Only called with --apply (the callers print the dry run and return before this)."""
        result = self._send("POST", f"/api/sn_sc/servicecatalog/items/{item['sys_id']}/order_now", requester, "order",
                            json_body={"sysparm_quantity": 1, "variables": variables})  # fmt: skip
        request_id = next((str(result[k]) for k in ("request_id", "sys_id") if _SYS_ID.fullmatch(str(result.get(k, "")))), None)
        if request_id is None:
            raise LiveError("the order answer has no request id; check the instance for a new request from the requester "
                            "and clean it up with `cleanup` (it may be unmarked)")  # fmt: skip
        rows = self.get("sc_req_item", admin, f"request={request_id}",
                        "sys_id,number,cat_item,opened_by,requested_for,assignment_group,short_description", limit=5)
        if len(rows) != 1 or rows[0].get("cat_item") != item["sys_id"] or rows[0].get("opened_by") != requester_row["sys_id"]:
            raise LiveError("the order did not produce exactly one ticket of the expected kind; inspect the instance")
        row = rows[0]
        self.vetted.add(row["sys_id"])
        try:
            self.write("PATCH", "sc_req_item", row["sys_id"], admin, "mark the ticket", {"short_description": short_description})
        except LiveError as problem:
            raise LiveError(f"ticket {row['number']} WAS CREATED but could not be marked ({problem}); mark or delete it by hand") from None
        return row

    def order_demo(self, server: str, port, protocol: str, cidr: str, justification: str) -> dict | None:
        """Order the "Open Inbound Port" item with a form the demo user filled in. The variables are validated strictly, the
        free-text justification is kept (up to 1000 characters) but ALWAYS starts with the [IG-TEST] marker, and the new
        ticket gets the marker in its short description, so the same record guard and vetting apply as for order-benign.
        Without --apply nothing is sent and None is returned. With it, returns {"number", "sys_id", "group"}."""
        variables = demo_variables(server, port, protocol, cidr, justification)
        admin, requester = self.s.require("admin"), self.s.require("requester")
        item = self.item()
        requester_row = self.user(requester[0])
        short = f"{MARKER} open {variables['port']}"
        shown = {k: v for k, v in variables.items() if k != "justification"}
        self.say(f"order '{ITEM_NAME}' as {requester[0]} with {json.dumps(shown)} and a marked justification")
        self.say(f"then mark the new ticket's short description as {short!r} (admin account, that ticket only)")
        if not self.apply:
            self.say("\nDRY RUN: nothing was ordered. Add --apply to order.")
            return None
        row = self._place_order(item, requester, requester_row, admin, variables, short)
        group_id = self._wait_for_group(row["sys_id"], str(row.get("assignment_group", "")), admin)
        group = self.name_of("sys_user_group", group_id, admin)
        self.say(f"\nordered: {row['number']}")
        return {"number": row["number"], "sys_id": row["sys_id"], "group": group}

    def vetted_ticket(self, number: str) -> tuple[TicketRef, Ticket]:
        """A ticket this tool created, read as the agent account. The marker is checked on the short description BEFORE the
        ticket (and its free text) is read, so another ticket's text is never fetched."""
        row = self.ritm(number, self.s.agent)
        if not str(row.get("short_description", "")).startswith(MARKER):
            raise Refused(f"{number} is not a ticket this tool created (needs the {MARKER} prefix)")
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        self.vet_ticket(ticket)
        return ref, ticket

    def comment_as_requester(self, number: str, text: str) -> bool:
        """The one tamper write of the demo: a customer-visible comment by the REQUESTER account on a vetted ticket, to show
        POST_APPROVAL_CHANGE. The text starts with the marker, is at most 500 characters and has no control characters.
        Without --apply nothing is written (returns False)."""
        requester = self.s.require("requester")
        body = demo_comment(text)
        ref, _ticket = self.vetted_ticket(number)
        self.say(f"{number}: customer-visible comment as {requester[0]} ({len(body)} characters)")
        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to post the comment.")
            return False
        self.write("PATCH", "sc_req_item", ref.sys_id, requester, "comment", {"comments": body})
        self.say("\ncomment posted.")
        return True

    def _wait_for_group(self, ritm_id: str, current: str, admin) -> str:
        """The flow sets the assignment group a moment after the order: look again, for up to GROUP_POLL_SECONDS."""
        waited = 0
        while not current and waited < GROUP_POLL_SECONDS:
            time.sleep(GROUP_POLL_INTERVAL)
            waited += GROUP_POLL_INTERVAL
            rows = self.get("sc_req_item", admin, f"sys_id={ritm_id}", "sys_id,assignment_group", limit=2)
            current = str(rows[0].get("assignment_group", "")) if rows else ""
        return current

    # ----- propose -----

    def propose(self, number: str, agent_kind: str = "form", model: str = "qwen2.5:3b", ollama_url: str = "http://localhost:11434", llm=None) -> None:
        """Write u_proposed_intent once. agent_kind "form" builds the intent from the form variables (no model). "ollama" lets the IntentAgent
        read the whole ticket (free text included) through a local model; an intent that differs from what the form says is written
        (the approver sees it) but MARKED in the portal store: it is shown as an attack case and never applied."""
        agent = self.s.agent
        row = self.ritm(number, agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        self.vet_ticket(ticket)
        if (ticket.proposed_intent or "").strip():
            raise Refused(f"{number} already has a proposed intent: it may be written once, before any approval")
        if self._read(lambda: self.tickets.get_approval(ref)).approvals:
            raise Refused(f"{number} already has an approval record: the intent may be written once, before any approval")
        v = ticket.variables
        try:
            intent = Intent.model_validate({
                "schema_version": 1, "ticket": ref.sys_id,
                "items": [{"request_type": "sg_port", "security_group": v["server"], "direction": "ingress",
                           "protocol": v["protocol"].lower(), "port": int(v["port"]), "cidr": v["source_ip_range"]}],
            })  # fmt: skip
        except KeyError as missing:
            raise Refused(f"the ticket has no variable {missing.args[0]!r}") from None
        except ValueError as problem:  # includes pydantic.ValidationError; never echo the values
            detail = "; ".join(safe_error_summary(problem)) if isinstance(problem, ValidationError) else "a value is not a number"
            raise Refused(f"the variables do not form a valid intent: {detail}") from None
        form_text = canonical_json(intent)
        matches_form = True
        if agent_kind == "ollama":
            from intentguard.agent.intent_agent import IntentAgent
            from intentguard.agent.llm_client import OllamaClient

            proposal = IntentAgent(llm or OllamaClient(model, base_url=ollama_url)).propose(ticket, [])
            if proposal.intent is None:
                raise Refused(f"the model gave no usable intent ({proposal.refusal}); nothing was written")
            intent = proposal.intent
            matches_form = canonical_json(intent) == form_text
        text = canonical_json(intent)
        who = "proposed by the IntentAgent" if agent_kind == "ollama" else "built with the Intent model from the form variables"
        self.say(f"intent for {number} ({who}):\n{text}")
        if agent_kind == "ollama":
            self.say("the agent's intent equals the form: " + ("yes" if matches_form else "NO. It will be marked and never applied."))
        self.say(f"sha-256: {intent_hash(intent)}")
        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to write u_proposed_intent as the agent account.")
            return
        try:
            self.tickets.propose_intent(ref, intent)  # agent account, u_proposed_intent only, with read-back
        except IntentAlreadyWrittenError as problem:
            raise Refused(str(problem)) from None
        except TicketSourceError as problem:
            raise LiveError(f"adapter: {problem}") from None
        self.say(f"\nwritten as {self.s.agent[0]} and read back identical: True")
        from dataclasses import replace

        from portal.store import PortalStore, Record

        with PortalStore() as store:  # the same store the portal reads: a marked ticket is plan-only and is never applied
            known = store.get(number) or Record(number, ref.sys_id)
            store.put(replace(known, matches_form=matches_form, attack=not matches_form))
        if not matches_form:
            self.say("marked in the portal store: the intent differs from the form (attack case, never applied)")
        else:
            self.say("recorded in the portal store: the intent equals the form")

    # ----- verify -----

    def _evidence(self, ref: TicketRef, store) -> ApprovalEvidence:
        return self._read(lambda: collect_evidence(self.tickets, store, ref, agent_user_name=self.s.ticket.username))

    @staticmethod
    def _current_hash(evidence: ApprovalEvidence) -> str:
        text = evidence.intent_text
        if text is None or not text.strip():
            return "(no intent)"
        try:
            return intent_hash(parse_intent_json(text))
        except Exception:  # noqa: BLE001 - what does not parse is reported as such, never echoed
            return "(the intent does not parse)"

    def _print_verdict(self, evidence: ApprovalEvidence, verdict: Verdict, heading: str = "verdict") -> None:
        """Reason codes, the current intent hash, the approver and decision time, the stored binding. No ticket text."""
        self.say(f"{heading}: {'PASS' if verdict.passed else 'FAIL'}")
        for reason in verdict.reasons:
            self.say(f"  {reason.value}")
        self.say(f"current intent hash: {self._current_hash(evidence)}")
        if not evidence.approvals:
            self.say("approval: none")
        for record in evidence.approvals:
            when = record.decided_at.isoformat() if record.decided_at else "(unknown)"
            self.say(f"approval: {record.state.value} by approver {record.approver.user_name}, decided at {when} by {record.decided_by or '(unknown)'}")
        bound = evidence.binding
        if bound is None:
            self.say("binding: none")
        else:
            self.say(f"binding: hash {bound.bound_hash}, approver {bound.approver_user_name}, decided at {bound.decided_at.isoformat()}, "
                     f"bound at {bound.bound_at.isoformat()}")  # fmt: skip

    def verify(self, number: str, bind: bool) -> bool:
        """Verify a ticket's approval. Read-only against ServiceNow. Without `bind` it writes nothing at all (the store
        is opened read-only and is not even created). With `bind` it writes ONLY to the local binding store, never to
        ServiceNow, and only for a ticket this tool vetted. Returns True when the (final) verdict is PASS."""
        row = self.ritm(number, self.s.agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        if bind:  # the ownership check comes first: an unvetted ticket never gets as far as the store
            self.vet_ticket(self._read(lambda: self.tickets.get_ticket(ref)))
        store = BindingStore(self.bindings_path) if bind else ReadOnlyBindingStore(self.bindings_path)
        with store:
            evidence = self._evidence(ref, store)
            verdict = verify_approval(evidence)
            self._print_verdict(evidence, verdict)
            if not bind:
                return verdict.passed
            try:
                bound = store.bind(evidence, _utcnow())  # the clock is read here, at the boundary, and passed in
            except BindingRefused as problem:
                self.say(f"\nnot bound: {', '.join(r.value for r in problem.reasons)}")
                return False
            except BindingConflict as problem:
                self.say(f"\nnot bound: {problem}")
                return False
            self.say(f"\nbound in {self.bindings_path}: hash {bound.bound_hash}, bound at {bound.bound_at.isoformat()}")
            self.say("(only the local store was written; nothing was sent to ServiceNow)\n")
            after = self._evidence(ref, store)
            final = verify_approval(after)
            self._print_verdict(after, final, "after binding")
            return final.passed

    # ----- gate-note -----

    def gate_note(self, number: str, plan_path: str, tfvars_path: str, commit: str, provenance_path: str | None,
                  require_provenance: bool) -> bool:  # fmt: skip
        """Run the gate for a ticket this tool created and post its summary as ONE work note by the agent account.

        Reads only (ticket, binding store, provenance store, two local files). The note text is gate_note_text(): codes
        and addresses from the gate, never a plan value or ticket text. The ownership guard runs first; without --apply
        the note is only shown. Returns True when the gate passes."""
        row = self.ritm(number, self.s.agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        self.vet_ticket(ticket)  # the [IG-TEST] marker guard, before anything else is read or computed
        if not _COMMIT_SHA.fullmatch(commit):
            raise Refused("--commit must be a full lowercase hex sha (40 or 64 characters)")
        try:
            plan = _load_plan(plan_path)
            tfvars = _read_limited(tfvars_path, 5 * 1024 * 1024)
        except UsageError as problem:
            raise Refused(str(problem)) from None
        with ReadOnlyBindingStore(self.bindings_path) as store:
            evidence = self._evidence(ref, store)
        record = find_provenance(provenance_path, ref.sys_id, plan) if provenance_path else None
        verdict = gate(evidence, plan, provenance=record, commit_sha=commit, tfvars_bytes=tfvars, require_provenance=require_provenance)
        text = gate_note_text(verdict)
        self.say(f"gate verdict for {number}: {'PASS' if verdict.passed else 'BLOCKED'}")
        self.say(f"work note (internal, not a comment) as {self.s.agent[0]}: {text!r}")
        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to post the note.")
            return verdict.passed
        try:
            self.tickets.add_work_note(ref, text)
        except TicketSourceError as problem:
            raise LiveError(f"adapter: {problem}") from None
        self.say("\nposted and read back from the journal.")
        return verdict.passed

    # ----- note -----

    def note(self, number: str) -> None:
        """Post one fixed, IntentGuard-generated work note as the agent. The text is never an input."""
        row = self.ritm(number, self.s.agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        self.vet_ticket(ticket)
        text = live_check_text(_utcnow())
        self.say(f"{number}: work note (internal, not a comment) as {self.s.agent[0]}: {text!r}")
        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to post the note.")
            return
        try:
            self.tickets.add_work_note(ref, text)
        except TicketSourceError as problem:
            raise LiveError(f"adapter: {problem}") from None
        self.say("\nposted and read back from the journal.")

    # ----- set-state -----

    def set_state(self, number: str, state: IGState, rejected: bool) -> None:
        """One write through the adapter: u_ig_state and the mapped RITM state, as the agent account."""
        agent = self.s.agent
        row = self.ritm(number, agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        self.vet_ticket(ticket)
        current = ticket.ig_state
        ritm_value = int(ritm_state_for(state, rejected=rejected))
        self.say(f"{number}: u_ig_state {current.value if current else '(none)'} -> {state.value}; "
                 f"RITM state {row.get('state')} -> {ritm_value}")  # fmt: skip
        if not can_transition(current, state):
            raise Refused(f"transition {current.value if current else '(none)'} -> {state.value} is not allowed by the state graph")
        if not self.apply:
            self.say("\nDRY RUN: nothing was written. Add --apply to write both fields as the agent account.")
            return
        try:
            self.tickets.set_state(ref, state, rejected=rejected)
        except InvalidTransitionError as problem:
            raise Refused(str(problem)) from None
        except TicketSourceError as problem:
            raise LiveError(f"adapter: {problem}") from None
        self.say(f"\nwritten as {self.s.agent[0]} and read back: u_ig_state = {state.value}, RITM state = {ritm_value}")

    # ----- approve -----

    def reject(self, number: str) -> None:
        """The approver rejects his own pending approval (same checks and guards as approve)."""
        self.approve(number, False, decision="rejected")

    def approve(self, number: str, allow_non_manager: bool, decision: str = "approved") -> None:
        if decision not in ("approved", "rejected"):
            raise Refused("the decision must be approved or rejected")
        admin, approver_creds = self.s.require("admin"), self.s.require("approver")
        row = self.ritm(number, admin)
        self.vet_row(row)
        approver = self.user(approver_creds[0])
        requested_for = self.one("sys_user", admin, f"sys_id={row['requested_for']}", "sys_id,user_name,manager", "requested_for user")
        if not row.get("u_proposed_intent"):
            raise Refused(f"{number} has no proposed intent yet: run `propose` first, so the approval follows it")
        records = self.get("sysapproval_approver", admin, f"sysapproval={row['sys_id']}", "sys_id,state,approver")
        mine = [r for r in records if r.get("approver") == approver["sys_id"] and r.get("state") == "requested"]
        if len(mine) != 1:
            on_parent = self.get("sysapproval_approver", admin, f"sysapproval={row['request']}", "sys_id,state,approver")
            raise Refused(f"expected exactly one pending approval for {approver_creds[0]} on {number}, found {len(mine)} "
                          f"({len(records)} approval record(s) on the ticket, {len(on_parent)} on its parent request)")  # fmt: skip
        is_manager = requested_for.get("manager") == approver["sys_id"]
        self.say(f"approver {approver_creds[0]} is the manager of the requester: {is_manager}")
        if not is_manager and not allow_non_manager:
            raise Refused("the approver is not the requester's manager (use --allow-non-manager only for a negative test)")
        self.vetted.add(mine[0]["sys_id"])
        self.say(f"approval record {mine[0]['sys_id'][:8]}...: requested -> {decision}, as {approver_creds[0]} with his own credentials")
        if not self.apply:
            self.say("\nDRY RUN: nothing was approved. Add --apply to approve.")
            return
        self.write("PATCH", "sysapproval_approver", mine[0]["sys_id"], approver_creds, decision, {"state": decision})
        after = self.one("sysapproval_approver", admin, f"sys_id={mine[0]['sys_id']}", "state", "approval record")
        self.say(f"\nstate is now {after.get('state')!r}. Run `smoke {number} --events-after-approval` next.")

    # ----- flowcheck (read-only) -----

    def _columns(self, table: str) -> dict[str, str] | None:
        """Column name -> referenced table ('' when not a reference), including inherited columns; None when the
        table cannot be found or read (the reason is kept in self._why)."""
        if table in self._cols:
            return self._cols[table]
        admin, columns, current = self.s.require("admin"), {}, table
        try:
            found = self.get("sys_db_object", admin, f"name={q(table)}", "name", limit=2)
            if not found:
                raise LiveError("no such table")
            for _ in range(8):  # up the inheritance chain
                for row in self.get("sys_dictionary", admin, f"name={q(current)}^elementISNOTEMPTY", "element,reference", limit=1000):
                    columns.setdefault(row["element"], row.get("reference") or "")
                parent = self.get("sys_db_object", admin, f"name={q(current)}", "name,super_class.name", limit=2)
                current = (parent[0].get("super_class.name") or "") if parent else ""
                if not current:
                    break
        except LiveError as problem:
            self._cols[table], self._why[table] = None, str(problem)
            return None
        self._cols[table] = columns
        return columns

    def _unreadable(self, table: str) -> None:
        self.say(f"  not readable: {table} ({self._why.get(table, 'unknown reason')})")

    def _line(self, row: dict, fields) -> str:
        parts = []
        for name in fields:
            value = " ".join(str(row.get(name, "")).split())
            if value:
                parts.append(f"{name}={value[:TEXT_LIMIT]!s}")
        return "  ".join(parts)

    def _try(self, table: str, query: str, wanted, *, limit: int = 100) -> list[dict] | None:
        """Rows of a query that only filters and selects on columns confirmed to exist. None = not readable."""
        columns = self._columns(table)
        if columns is None:
            self._unreadable(table)
            return None
        fields = [f for f in wanted if f in columns]
        try:
            return self.get(table, self.s.require("admin"), query, ",".join(fields) or "sys_id", limit=limit)
        except LiveError as problem:
            self._why[table] = str(problem)
            self._unreadable(table)
            return None

    def _type_names(self, ref_table: str, ids: set[str]) -> dict[str, str]:
        names: dict[str, str] = {}
        for chunk in (sorted(ids)[i : i + 50] for i in range(0, len(ids), 50)):
            if not all(_SYS_ID.fullmatch(i) for i in chunk):
                continue
            rows = self._try(ref_table, f"sys_idIN{','.join(chunk)}", ("sys_id", "name"), limit=100)
            names.update({r["sys_id"]: str(r.get("name", "")) for r in rows or []})
        return names

    def _instances(self, scope_id: str) -> tuple[list[tuple[float, str, str]], bool]:
        """(order, type name, table) of the action and logic instances attached to one flow or snapshot id, and
        whether at least one instance table could be queried at all."""
        items, checked = [], False
        for table, type_columns in INSTANCE_TABLES:
            columns = self._columns(table)
            if columns is None or "flow" not in columns:
                continue
            type_column = next((c for c in type_columns if c in columns), None)
            wanted = (*INSTANCE_FIELDS, *([type_column] if type_column else []))
            rows = self._try(table, f"flow={scope_id}", wanted, limit=300)
            if rows is None:
                continue
            checked = True
            names = self._type_names(columns[type_column], {r[type_column] for r in rows if r.get(type_column)}) if type_column and columns.get(type_column) else {}  # fmt: skip
            for row in rows:
                label = names.get(row.get(type_column, ""), "") or row.get("name") or row.get("label") or f"(unnamed {row['sys_id'][:8]})"
                order = next((row[k] for k in ("order", "position") if str(row.get(k, "")).replace(".", "", 1).isdigit()), "0")
                items.append((float(order), str(label), table))
        return sorted(items), checked

    @staticmethod
    def _verdict(name: str, published, published_known: bool, draft) -> str:
        has = lambda items: any(name.lower() in label.lower() for _, label, _ in items)  # noqa: E731
        in_draft = has(draft)
        if not published_known:
            return f"  {name}: cannot tell for the published version (unknown snapshot or instances not readable); " \
                   f"{'present' if in_draft else 'absent'} in the draft"  # fmt: skip
        if has(published):
            return f"  {name}: PRESENT in the published version" + ("" if in_draft else " (and absent from the draft)")
        return f"  {name}: " + ("only in the DRAFT, not in the published version" if in_draft else "absent from both the published version and the draft")

    def flowcheck(self, execution_id: str) -> None:
        admin = self.s.require("admin")
        if not _SYS_ID.fullmatch(execution_id):
            raise Refused("--execution must be a 32-character sys_id")
        self._cols, self._why = {}, {}
        self.say("Nothing is written. Admin account, GET only; columns and tables are discovered before they are used.\n")

        self.say(f"1. The flow record ({TARGET_FLOW!r})")
        columns = self._columns("sys_hub_flow")
        if columns is None:
            self._unreadable("sys_hub_flow")
            return
        flows = self._try("sys_hub_flow", f"name={q(TARGET_FLOW)}", FLOW_FIELDS, limit=10) or []
        if not flows:
            self.say("  no record with that name")
            return
        if len(flows) > 1:
            self.say(f"  {len(flows)} records share this name (a flow and its snapshots can)")
        for row in flows:
            self.say("  " + self._line(row, FLOW_FIELDS))
        missing = [f for f in ("status", "active", *SNAPSHOT_POINTERS) if f not in columns]
        if missing:
            self.say(f"  columns not present on sys_hub_flow in this release: {', '.join(missing)}")
        published_id = None
        for pointer in SNAPSHOT_POINTERS:
            for row in flows:
                target = str(row.get(pointer, ""))
                if pointer not in columns or not _SYS_ID.fullmatch(target):
                    continue
                ref_table = columns[pointer] or "sys_hub_flow"
                found = self._try(ref_table, f"sys_id={target}", SNAPSHOT_FIELDS, limit=2)
                detail = self._line(found[0], SNAPSHOT_FIELDS) if found else "(row not readable)"
                self.say(f"  {pointer} -> {ref_table}: {detail}")
                if pointer == "master_snapshot":
                    published_id = target
        if published_id is None:
            self.say("  published snapshot: none found (master_snapshot is empty or missing: never published, "
                     "or the pointer is not readable)")  # fmt: skip
        else:
            self.say(f"  published snapshot: {published_id} (master_snapshot)")

        self.say("\n2. Catalog item link")
        item_columns = self._columns("sc_cat_item")
        if item_columns is None or "flow_designer_flow" not in item_columns:
            self.say("  not readable: sc_cat_item.flow_designer_flow")
        else:
            linked = self._try("sc_cat_item", f"sys_id={self.item()['sys_id']}", ("sys_id", "name", "flow_designer_flow"), limit=2) or []
            value = str(linked[0].get("flow_designer_flow", "")) if linked else ""
            ids = {str(r["sys_id"]) for r in flows}
            if not value:
                self.say("  flow_designer_flow is empty: the item is not linked to any flow")
            else:
                name = self.name_of("sys_hub_flow", value, admin)
                self.say(f"  flow_designer_flow -> {name!r} ({value}); points at the same flow: {value in ids}")

        self.say("\n3. Action and logic instances, in execution order")
        for table, _ in INSTANCE_TABLES:
            if self._columns(table) is None:
                self._unreadable(table)
        draft: list = []
        draft_checked = False
        for row in flows:
            items, checked = self._instances(str(row["sys_id"]))
            draft += items
            draft_checked |= checked
        published, published_known = ([], False)
        if published_id:
            published, published_known = self._instances(published_id)
        for title, items, known in (("published snapshot", published, published_known),
                                    ("flow record (the working copy, i.e. the draft)", draft, draft_checked)):  # fmt: skip
            self.say(f"  {title}:" + ("" if known else " not readable or not available"))
            for number, (order, label, table) in enumerate(items, 1):
                self.say(f"    {number}. {label}  [{table}, order {order:g}]")
            if known and not items:
                self.say("    0 instances found (the definition may be stored elsewhere in this release)")
        for name in WATCHED:
            self.say(self._verdict(name, published, published_known and bool(published), draft))

        self.say("\n4. Last 3 executions of this flow (sys_flow_context)")
        context_columns = self._columns("sys_flow_context")
        if context_columns is None:
            self._unreadable("sys_flow_context")
        else:
            flow_column = next((c for c in CONTEXT_FLOW_COLUMNS if c in context_columns), None)
            if flow_column:
                query = f"{flow_column}IN{','.join(str(r['sys_id']) for r in flows)}^ORDERBYDESCsys_created_on"
            elif "name" in context_columns:
                query = f"name={q(TARGET_FLOW)}^ORDERBYDESCsys_created_on"
            else:
                query = None
                self.say("  not readable: sys_flow_context (no column to find this flow's executions by)")
            if query:
                rows = self._try("sys_flow_context", query, CONTEXT_FIELDS, limit=3)
                for row in rows or []:
                    marker = "  <- the execution you named" if row.get("sys_id") == execution_id else ""
                    self.say("  " + self._line(row, CONTEXT_FIELDS) + marker)
                if rows is not None and not rows:
                    self.say("  no executions found")
            named = self._try("sys_flow_context", f"sys_id={execution_id}", CONTEXT_FIELDS, limit=2)
            if named is not None:
                self.say(("  named execution: " + self._line(named[0], CONTEXT_FIELDS)) if named else "  named execution: not found")

        self.say(f"\n5. Executed action rows of execution {execution_id}")
        try:  # the dictionary itself is read directly: its columns are known
            references = self.get("sys_dictionary", admin, "internal_type=reference^reference=sys_flow_context", "name,element", limit=50)
        except LiveError as problem:
            self._why["sys_dictionary"] = str(problem)
            self._unreadable("sys_dictionary")
            references = None
        tables = sorted({(str(r["name"]), str(r["element"])) for r in references or [] if r.get("name") != "sys_flow_context"})
        if references is not None and not tables:
            self.say("  no table with a reference to sys_flow_context was found")
        for table, element in tables[:8]:
            if not table.startswith(READ_PREFIXES):
                self.say(f"  skipped {table}: outside the flow tables")
                continue
            rows = self._try(table, f"{element}={execution_id}^ORDERBYsys_created_on", EXEC_FIELDS, limit=100)
            if rows is None:
                continue
            self.say(f"  {table} (by {element}): {len(rows)} row(s)")
            for row in rows:
                self.say("    " + self._line(row, EXEC_FIELDS))

    # ----- smoke (read-only) -----

    def _read(self, call):
        try:
            return call()
        except TicketSourceError as problem:
            raise LiveError(f"adapter: {problem}") from None

    def smoke(self, number: str, events_after_approval: bool) -> None:
        row = self.ritm(number, self.s.agent)
        ref = TicketRef(sys_id=row["sys_id"], number=row["number"])
        ticket = self._read(lambda: self.tickets.get_ticket(ref))
        evidence = self._read(lambda: self.tickets.get_approval(ref))
        self.say(f"ticket {ref.number}")
        self.say(f"  catalog item: {ticket.catalog_item}; assignment group: {ticket.assignment_group or '(none)'}")
        self.say(f"  opened by: {ticket.opened_by.user_name}; requested for: {ticket.requested_for.user_name}")
        self.say(f"  u_ig_state: {ticket.ig_state.value if ticket.ig_state else '(none)'}")
        self.say(f"  structured variables: {json.dumps(ticket.variables, sort_keys=True)}")
        self.say("\nintent")
        if ticket.proposed_intent is None:
            self.say("  not proposed yet")
        else:
            try:
                parsed = parse_intent_json(ticket.proposed_intent)
                self.say(f"  valid, {len(parsed.items)} item(s), sha-256 {intent_hash(parsed)}")
                self.say(f"  names this ticket: {parsed.ticket == ref.sys_id}")
            except ValidationError as problem:
                self.say("  INVALID: " + "; ".join(safe_error_summary(problem)))
            except ValueError:
                self.say("  INVALID: not parseable JSON of the right shape")
        self.say(f"  u_intent_hash on the ticket: {ticket.intent_hash or '(none)'} (display only)")

        self.say("\napproval")
        manager = evidence.requested_for_manager
        self.say(f"  requester is requested_for: {evidence.requester.sys_id == evidence.requested_for.sys_id}; "
                 f"manager of requested_for: {manager.user_name if manager else '(none)'}")  # fmt: skip
        if not evidence.approvals:
            self.say("  no approval records on the ticket")
        decided_times = []
        created = {r["sys_id"]: r for r in self.get("sysapproval_approver", self.s.agent, f"sysapproval={ref.sys_id}",
                                                    "sys_id,sys_created_on,sys_created_by")}  # fmt: skip
        for record in evidence.approvals:
            who = record.approver
            made = created.get(record.sys_id, {})
            self.say(f"  {record.sys_id[:8]}...: created {made.get('sys_created_on') or '(unknown)'} by {made.get('sys_created_by') or '(unknown)'}")
            self.say(f"    {record.state.value} by approver {who.user_name}; "
                     f"is manager: {bool(manager and who.sys_id == manager.sys_id)}; "
                     f"differs from requester and requested_for: {who.sys_id not in (evidence.requester.sys_id, evidence.requested_for.sys_id)}; "
                     f"decided at {record.decided_at.isoformat() if record.decided_at else '(unknown)'} by {record.decided_by or '(unknown)'}")  # fmt: skip
            if record.state.value == "approved" and record.decided_at:
                decided_times.append(record.decided_at)
        if len(evidence.approvals) > 1:
            self.say(f"  NOTE: {len(evidence.approvals)} approval records; the design requires exactly one")

        rejected = [r for r in evidence.approvals if r.state is ApprovalState.REJECTED]
        if events_after_approval:
            if rejected:  # a rejection is a decision, but not an approval: there is nothing to compare changes against
                since, basis = ticket.created_at, "ticket creation (the approval was rejected)"
            elif decided_times:
                since, basis = min(decided_times), "the (first) approval decision"
            else:
                since, basis = ticket.created_at, "ticket creation (no decided approval yet)"
            self.say(f"\nchanges since {basis} ({since.isoformat()}), metadata only")
            for line in self._rejected_lines(rejected):
                self.say(f"  {line}")
            events = self._read(lambda: self.tickets.get_changes_since(ref, since))
            for e in events:
                self.say(self._event_line(e))
            self.say(f"  {len(events)} event(s). Not filtered: IntentGuard's own writes and system bookkeeping "
                     "(approval field, approval history) appear here; the verifier decides what to ignore.")  # fmt: skip
            self._blocking_section(events, decided_times, evidence, ticket, rejected)

    @staticmethod
    def _rejected_lines(rejected: list) -> list[str]:
        """A rejected approval is decided, so it is never reported as 'no decided approval'. One line per record."""
        return [
            f"approval REJECTED at {r.decided_at:%Y-%m-%d %H:%M:%S} UTC by {r.approver.user_name}: there is no valid approval, "
            "so a PR for this ticket must be blocked; the post-approval rules do not apply."
            if r.decided_at else
            f"approval REJECTED at (unknown time) by {r.approver.user_name}: there is no valid approval, "
            "so a PR for this ticket must be blocked; the post-approval rules do not apply."
            for r in rejected
        ]

    def _blocking_section(self, events: list[ChangeEvent], decided_times: list, evidence, ticket: Ticket, rejected: list) -> None:
        """The same events, passed through the post-approval rules (verifier/post_approval.py). No new requests."""
        self.say("\nblocking events (after the allow-list and the agent's own writes are applied)")
        if rejected:
            for line in self._rejected_lines(rejected):
                self.say(f"  {line}")
            return
        if not decided_times:
            self.say("  not applicable: there is no decided approval, so nothing can have changed after it")
            return
        blocking = blocking_events(events, decided_at=min(decided_times), approver_user_name=approver_of_record(evidence),
                                   agent_user_name=self.s.ticket.username)  # fmt: skip
        self.say(f"blocking events: {len(blocking)}")
        for e in blocking:
            self.say(f"  BLOCKING {e.at:%Y-%m-%d %H:%M:%S} {e.table}.{e.field or '-'} by {e.by} ({e.kind.value})")

    @staticmethod
    def _event_line(e: ChangeEvent) -> str:
        return f"  {e.at:%Y-%m-%d %H:%M:%S} {e.kind.value:<18} {e.table} field={e.field or '-'} by={e.by}"

    # ----- cleanup -----

    def cleanup(self, only: str | None = None) -> None:
        admin = self.s.require("admin")
        item, requester = self.item(), self.user(self.s.require("requester")[0])
        rows = self.get("sc_req_item", admin,
                        f"cat_item={item['sys_id']}^requested_for={requester['sys_id']}^short_descriptionSTARTSWITH{MARKER}",
                        "sys_id,number,request,short_description,cat_item,opened_by,requested_for,state", limit=200)  # fmt: skip
        ours = []
        for row in rows:  # the server filter is not trusted: every row is checked again here
            try:
                self.vet_row(row)
            except Refused:
                continue
            if only is None or row.get("number") == only:
                ours.append(row)
        self.say(f"{MARKER} tickets of {self.s.requester_username} for {ITEM_NAME!r}: {len(ours)}")
        for row in ours:
            self.say(f"  {row['number']} (state {row.get('state')})")
        if not ours:
            return
        if not self.apply:
            self.say("\nDRY RUN: nothing was deleted. Add --apply to delete these tickets (and their parent requests when empty).")
            return
        for row in ours:
            self.write("DELETE", "sc_req_item", row["sys_id"], admin, f"delete {row['number']}")
            self.say(f"  deleted {row['number']}")
            request_id = row.get("request")
            if _SYS_ID.fullmatch(str(request_id or "")):
                left = self.get("sc_req_item", admin, f"request={request_id}", "sys_id", limit=1)
                parent = self.get("sc_request", admin, f"sys_id={request_id}", "sys_id,opened_by", limit=2)
                if not left and len(parent) == 1 and parent[0].get("opened_by") == requester["sys_id"]:
                    self.vetted.add(request_id)
                    self.write("DELETE", "sc_request", request_id, admin, "delete the parent request")
                    self.say("  deleted its (now empty) parent request")
        remaining = self.get("sc_req_item", admin, f"short_descriptionSTARTSWITH{MARKER}^requested_for={requester['sys_id']}", "sys_id", limit=5)
        self.say(f"\nremaining {MARKER} tickets of the requester: {len(remaining)}")


# ----- Command line -----


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m servicenow.live",
        description="Live scenario tool for the PDI. Dry-run by default; changes only with --apply (smoke never writes).",
    )
    parser.add_argument("--env-file", default=".env")
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name: str, help_text: str, *, writes: bool = True, number: bool = False):
        p = sub.add_parser(name, help=help_text)
        if number:
            p.add_argument("number", metavar="RITM")
        if writes:
            p.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
        return p

    p = command("prepare", "show (and with --apply make) the setup changes")
    p.add_argument("--clear-stray", default=STRAY_DEFAULT, metavar="RITM", help=f"ticket whose stray u_ig_state may be cleared (default {STRAY_DEFAULT})")  # fmt: skip
    p.add_argument("--flow-field", metavar="FIELD", help="the sc_cat_item field to link the flow with, if more than one fits")  # fmt: skip
    p = command("order-benign", "order the benign request as the requester")
    p.add_argument("--server", default=None, metavar="NAME", help="the security group name to order (default sg-web; AWS refuses names that start with sg-)")  # fmt: skip
    p = command("propose", "write u_proposed_intent as the agent account", number=True)
    p.add_argument("--agent", choices=("form", "ollama"), default="form", help="form: build the intent from the form variables (default). ollama: the IntentAgent proposes it; a difference from the form is marked and never applied")  # fmt: skip
    p.add_argument("--model", default="qwen2.5:3b")
    p.add_argument("--ollama-url", default="http://localhost:11434")
    p = command("approve", "approve as the approver, with his own credentials", number=True)
    p.add_argument("--allow-non-manager", action="store_true", help="negative tests only")
    p = command("smoke", "read-only summary", writes=False, number=True)
    p.add_argument("--events-after-approval", action="store_true")
    p = command("flowcheck", "read-only diagnosis of the flow's published version and executions", writes=False)
    p.add_argument("--execution", default=DEFAULT_EXECUTION, metavar="SYS_ID", help="sys_flow_context sys_id to inspect")
    p = command("verify", "verify a ticket's approval (read-only; --bind also records the binding locally)", writes=False, number=True)
    p.add_argument("--bind", action="store_true", help="record the binding in the local store (never in ServiceNow)")
    p.add_argument("--bindings-db", default=None, metavar="PATH", help=f"the binding store (default {DEFAULT_PATH.as_posix()})")
    command("note", "post a fixed IntentGuard work note as the agent (the text is not an input)", number=True)
    p = command("set-state", "write u_ig_state (and the mapped RITM state) as the agent account", number=True)
    p.add_argument("state", choices=[s.value for s in IGState], help="the new IntentGuard state")
    p.add_argument("--rejected", action="store_true", help="with 'closed': the approval was rejected (RITM state Closed Incomplete)")
    p = command("gate-note", "run the plan gate and post its summary as one work note by the agent account", number=True)
    p.add_argument("--plan", required=True, metavar="plan.json")
    p.add_argument("--tfvars", required=True, metavar="vars.json")
    p.add_argument("--commit", required=True, metavar="SHA")
    p.add_argument("--provenance", default=None, metavar="PATH", help="the provenance store (opened read-only)")
    p.add_argument("--require-provenance", action="store_true")
    p.add_argument("--bindings-db", default=None, metavar="PATH", help=f"the binding store (default {DEFAULT_PATH.as_posix()})")
    command("cleanup", f"list (and with --apply delete) the {MARKER} tickets")
    return parser


def main(argv: list[str] | None = None, *, transport: httpx.BaseTransport | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not Path(args.env_file).is_file():
        print(f"No .env file found at {args.env_file}. See .env.example.", file=sys.stderr)
        return 2
    try:
        settings = load_live_settings(args.env_file)
    except ConfigError as problem:
        print(f"Configuration problem: {problem}", file=sys.stderr)
        return 2
    apply = bool(getattr(args, "apply", False))
    live = Live(settings, apply=apply, transport=transport, bindings_path=getattr(args, "bindings_db", None) or DEFAULT_PATH)
    if args.command == "verify":
        mode = "read-only, plus a local write to the binding store only (--bind)" if args.bind else "read-only (nothing is written anywhere)"
    else:
        mode = "read-only" if args.command in ("smoke", "flowcheck") else ("APPLY (changes will be made)" if apply else "DRY RUN (no changes)")
    print(f"IntentGuard live tool: {args.command}\ninstance: {settings.ticket.instance_url}\nmode: {mode}\n")
    passed = True
    try:
        if args.command == "prepare":
            live.prepare(args.clear_stray, args.flow_field)
        elif args.command == "order-benign":
            live.order_benign(args.server)
        elif args.command == "propose":
            live.propose(args.number, args.agent, args.model, args.ollama_url)
        elif args.command == "approve":
            live.approve(args.number, args.allow_non_manager)
        elif args.command == "smoke":
            live.smoke(args.number, args.events_after_approval)
        elif args.command == "flowcheck":
            live.flowcheck(args.execution)
        elif args.command == "note":
            live.note(args.number)
        elif args.command == "set-state":
            live.set_state(args.number, IGState(args.state), args.rejected)
        elif args.command == "verify":
            passed = live.verify(args.number, args.bind)
        elif args.command == "gate-note":
            passed = live.gate_note(args.number, args.plan, args.tfvars, args.commit, args.provenance, args.require_provenance)
        else:
            live.cleanup()
    except ConfigError as problem:
        print(f"Configuration problem: {problem}", file=sys.stderr)
        return 2
    except GuardViolation as problem:
        print(f"BLOCKED BY GUARD: {problem}", file=sys.stderr)
        return 1
    except BindingError as problem:
        print(f"ERROR: the binding store: {problem}", file=sys.stderr)
        return 1
    except ProvenanceError as problem:
        print(f"ERROR: the provenance store: {problem}", file=sys.stderr)
        return 1
    except Refused as problem:
        print(f"REFUSED: {problem}", file=sys.stderr)
        return 1
    except LiveError as problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    return 0 if passed else 1  # verify and gate-note can fail without an error: they exit 1 unless the verdict is PASS


if __name__ == "__main__":
    sys.exit(main())
