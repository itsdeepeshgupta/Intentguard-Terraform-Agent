"""A small in-memory fake of the ServiceNow Table API, for testing servicenow/bootstrap.py offline.

It understands only what the check sends: GET /api/now/table/<table>[/<sys_id>], Basic auth, sysparm_query with
`field=value`, `fieldINa,b`, `fieldISEMPTY`, `^` (AND) and `^OR`, sysparm_fields, sysparm_limit, X-Total-Count.
It proves the check interprets answers correctly and that its queries match something. It cannot prove that a
real instance answers the same way: only running --check against the PDI does that.
"""

from __future__ import annotations

import base64
import copy
import re

import httpx
from tests.creds import make_password

ADMIN = ("admin", make_password())
AGENT = ("intentguard.agent", make_password())
EVIDENCE = ("intentguard.evidence", make_password())

_COND = re.compile(
    r"^(?P<f>[a-z_][\w.]*?)(?:(?P<empty>ISEMPTY)|(?P<notempty>ISNOTEMPTY)|STARTSWITH(?P<sw>.*)|IN(?P<in>.+)"
    r"|(?P<op>>=|<=|!=|>|<)(?P<val>.*)|=(?P<eq>.*))$"
)


def _matches(row: dict, query: str | None) -> bool:
    if not query:
        return True
    groups: list[list[str]] = []
    for token in query.split("^"):
        if token.startswith("ORDERBY"):
            continue
        if token.startswith("OR") and groups:
            groups[-1].append(token[2:])
        else:
            groups.append([token])

    def cond(text: str) -> bool:
        m = _COND.match(text)
        if not m:
            raise AssertionError(f"fake cannot parse condition {text!r}")
        value = row.get(m["f"])
        if m["empty"]:
            return value in (None, "")
        if m["notempty"]:
            return value not in (None, "")
        if m["sw"] is not None:
            return str(value if value is not None else "").lower().startswith(m["sw"].lower())
        if m["op"]:  # strings compare correctly for 'YYYY-MM-DD HH:MM:SS' and for the equality operators
            left, right = str(value if value is not None else ""), m["val"]
            return {">=": left >= right, "<=": left <= right, ">": left > right, "<": left < right,
                    "!=": left.lower() != right.lower()}[m["op"]]  # fmt: skip
        if m["in"] is not None:
            return str(value) in m["in"].split(",")
        return str(value).lower() == m["eq"].lower()

    return all(any(cond(c) for c in group) for group in groups)


def _order(rows: list[dict], query: str | None) -> list[dict]:
    """ORDERBY<field> / ORDERBYDESC<field> tokens, applied right to left so the first one wins."""
    for token in reversed([t for t in (query or "").split("^") if t.startswith("ORDERBY")]):
        desc = token.startswith("ORDERBYDESC")
        key = token[len("ORDERBYDESC" if desc else "ORDERBY"):]
        rows = sorted(rows, key=lambda r: str(r.get(key, "")), reverse=desc)
    return rows


def _row(**kw):
    return kw


def default_tables() -> dict[str, list[dict]]:
    custom = [
        _row(name="sc_req_item", element="u_proposed_intent", internal_type="string", max_length="4000", active="true", audit="true"),
        _row(name="sc_req_item", element="u_intent_hash", internal_type="string", max_length="64", active="true", audit="true"),
        _row(name="sc_req_item", element="u_ig_state", internal_type="string", max_length="40", active="true", audit="true"),
    ]  # fmt: skip
    table_entries = [_row(name=t, element="", internal_type="collection", audit="true") for t in
                     ("sc_req_item", "sc_item_option", "sysapproval_approver")]  # fmt: skip
    state_field = [_row(name="task", element="state", internal_type="integer", audit="true")]
    states = [("-5", "Pending"), ("1", "Open"), ("2", "Work in Progress"), ("3", "Closed Complete"),
              ("4", "Closed Incomplete"), ("7", "Closed Skipped")]  # fmt: skip

    def variable(name, kind="6", mandatory="false", cat="ci-1", active="true"):
        return _row(sys_id=f"var-{name}", name=name, question_text=name, type=kind, mandatory=mandatory, active=active,
                    cat_item=cat, sys_created_on="2026-11-20 10:00:00")

    tables = {
        "sys_user": [
            _row(sys_id="u-admin", user_name="admin", active="true", locked_out="false"),
            _row(sys_id="u-agent", user_name="intentguard.agent", active="true", locked_out="false"),
            _row(sys_id="u-evidence", user_name="intentguard.evidence", active="true", locked_out="false"),
            _row(sys_id="u-anita", user_name="anita", active="true", locked_out="false"),
        ],
        "sys_user_has_role": [
            {"user": "u-agent", "role.name": "itil", "inherited": "false"},
            {"user": "u-agent", "role.name": "sn_request_read", "inherited": "true"},
            {"user": "u-anita", "role.name": "approver_user", "inherited": "false"},
            {"user": "u-evidence", "role.name": "itil", "inherited": "false"},
        ],
        "sys_db_object": [{"name": "sc_req_item", "label": "Requested Item", "super_class.name": "task"}],
        "sc_cat_item": [_row(sys_id="ci-1", name="Open Inbound Port", active="true")],
        "io_set_item": [],
        "item_option_new": [
            variable("server", mandatory="true"),
            variable("port", mandatory="true"),
            variable("protocol", kind="5"),
            variable("source_ip_range", mandatory="true"),
            variable("business_justification", kind="2"),
            variable("old_unused", active="false"),
            variable("other_item_variable", cat="ci-2"),
        ],
        "sys_dictionary": custom + table_entries + state_field,
        "sys_choice": [_row(name="task", element="state", inactive="false", value=v, label=l) for v, l in states],
        "sys_audit": [_row(sys_id=f"aud-{t}", tablename=t) for t in ("sc_req_item", "sc_item_option", "sysapproval_approver")],
    }  # fmt: skip
    for t in ("sc_req_item", "sc_request", "sc_item_option", "sc_item_option_mtom", "sys_user_group",
              "sysapproval_approver", "sys_journal_field", "sys_attachment", "sys_audit_delete"):  # fmt: skip
        tables.setdefault(t, [_row(sys_id=f"{t}-1", sys_created_on="2026-11-20 10:00:00")])
    for row in tables["sys_audit"]:
        row.setdefault("sys_created_on", "2026-11-20 10:00:00")
    for row in tables["sys_user"]:
        row.setdefault("sys_created_on", "2026-11-20 10:00:00")
    return tables


class FakeServiceNow:
    def __init__(self) -> None:
        self.users = {ADMIN[0]: ADMIN[1], AGENT[0]: AGENT[1], EVIDENCE[0]: EVIDENCE[1]}
        # The agent account cannot read the evidence tables (ServiceNow answers 404), like on the real instance.
        self.agent_hidden = {"sys_journal_field", "sys_attachment", "sys_audit", "sys_audit_delete"}
        self.tables = default_tables()
        self.deny: set[tuple[str, str]] = set()  # (user, table) -> 403
        self.hibernating = False
        self.requests: list[tuple[str, str, str]] = []  # (method, path, user)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        response = self._handle(request)
        user = self._user(request)
        if user is not None and response.status_code < 400:
            response.headers["set-cookie"] = f"JSESSIONID=session-of-{user}; Path=/; Secure; HttpOnly"
        return response

    @staticmethod
    def _session_user(request: httpx.Request) -> str | None:
        for part in request.headers.get("cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "JSESSIONID" and value.startswith("session-of-"):
                return value.removeprefix("session-of-")
        return None

    def _handle(self, request: httpx.Request) -> httpx.Response:
        user = self._user(request)
        cookie_user = self._session_user(request)
        if cookie_user is not None:  # like the real instance: a live session wins over the Basic credentials
            user = cookie_user
        self.requests.append((request.method, request.url.path, user or ""))
        if self.hibernating:
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>Instance Hibernating</html>")
        if user is None:
            return httpx.Response(401, json={"error": {"message": "User Not Authenticated"}, "status": "failure"})
        parts = request.url.path.strip("/").split("/")
        assert parts[:3] == ["api", "now", "table"], request.url.path
        table = parts[3]
        if user == AGENT[0] and table in self.agent_hidden:
            return httpx.Response(404, json={"error": {"message": "Invalid table"}, "status": "failure"})
        if (user, table) in self.deny:
            return httpx.Response(403, json={"error": {"message": "Insufficient rights"}, "status": "failure"})
        params = dict(request.url.params)
        rows = [copy.deepcopy(r) for r in self.tables.get(table, []) if _matches(r, params.get("sysparm_query"))]
        rows = _order(rows, params.get("sysparm_query"))
        if len(parts) == 5:  # a single record by sys_id
            rows = [r for r in rows if r.get("sys_id") == parts[4]]
            if not rows:
                return httpx.Response(404, json={"error": {"message": "No Record found"}, "status": "failure"})
            return httpx.Response(200, json={"result": self._project(rows[0], params)})
        total = len(rows)
        limit = int(params.get("sysparm_limit", "10000"))
        offset = int(params.get("sysparm_offset", "0"))
        result = [self._project(r, params) for r in rows[offset:offset + limit]]
        return httpx.Response(200, json={"result": result}, headers={"X-Total-Count": str(total)})

    @staticmethod
    def _project(row: dict, params: dict) -> dict:
        fields = params.get("sysparm_fields")
        return {k: v for k, v in row.items() if not fields or k in fields.split(",")}

    def _user(self, request: httpx.Request) -> str | None:
        header = request.headers.get("authorization", "")
        if not header.startswith("Basic "):
            return None
        name, _, password = base64.b64decode(header[6:]).decode().partition(":")
        return name if self.users.get(name) == password else None
