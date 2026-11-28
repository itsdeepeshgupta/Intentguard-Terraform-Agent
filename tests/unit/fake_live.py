"""A fake ServiceNow that also accepts the writes servicenow/live.py makes: the catalog order API, PATCH and
DELETE on the Table API, with per-account permissions. It mimics only what the tool needs:

- the catalog order API creates a request, a ticket, its variable rows and (when the right flow is linked)
  assigns Cloud Infra and creates an approval record for the requester's manager;
- permissions: admin may patch/delete anything the tool touches; the agent may write only u_proposed_intent and
  u_ig_state; an approver may patch only his own approval record; nobody else may write;
- sessions cookies win over credentials, like the real instance (see FakeServiceNow).
"""

from __future__ import annotations

import hashlib
import json
import re

import httpx

from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE, FakeServiceNow
import secrets
from tests.creds import make_password

ANITA = ("anita.verma", make_password())
RAVI = ("ravi.shankar", make_password())
SECRET_TEXT = f"SECRET-TICKET-TEXT-{secrets.token_hex(6)}"
CREATED = "2026-11-22 11:00:00"  # when tickets, variables and approval records are created
NOW = "2026-11-22 12:00:00"  # when a write by the tool happens (the approver's decision)
AGENT_AT = "2026-11-22 11:30:00"  # when the agent account writes: before the approval, as in a real run
# Fields the instance audits on sc_req_item. Observed on the PDI: the agent's state write and its work note both
# appear in sys_audit (a work note is two events: this audit row and the journal entry).
AUDITED_RITM_FIELDS = frozenset({"u_ig_state", "u_intent_hash", "u_proposed_intent", "state", "work_notes"})
AGENT_FIELDS = frozenset({"u_proposed_intent", "u_ig_state", "state", "u_intent_hash", "work_notes"})


def hid(label: str) -> str:
    return hashlib.md5(label.encode()).hexdigest()


class LiveFake(FakeServiceNow):
    def __init__(self) -> None:
        super().__init__()
        self.users.update({ANITA[0]: ANITA[1], RAVI[0]: RAVI[1]})
        self.writes: list[dict] = []  # method, path, user, body
        self.flow_waiting: set[str] = set()  # tickets whose approval the flow creates once the intent is written
        self.agent_at = AGENT_AT  # tests move this after the approval to model the agent writing late
        self.drop_writes = False  # answer a PATCH with 200 but store nothing (a silently ignored write)
        self.override: dict[str, str] = {}  # values a "business rule" forces after a PATCH
        self.item_id = hid("item")
        self.target_flow_id = hid("flow-target")
        self.counter = 10003
        self.ids = {n: hid(f"user-{n}") for n in (ADMIN[0], AGENT[0], EVIDENCE[0], ANITA[0], RAVI[0])}
        users = [
            {"sys_id": self.ids[ADMIN[0]], "user_name": ADMIN[0], "active": "true", "manager": ""},
            {"sys_id": self.ids[AGENT[0]], "user_name": AGENT[0], "active": "true", "manager": ""},
            {"sys_id": self.ids[EVIDENCE[0]], "user_name": EVIDENCE[0], "active": "true", "manager": ""},
            {"sys_id": self.ids[ANITA[0]], "user_name": ANITA[0], "active": "true", "manager": self.ids[RAVI[0]]},
            {"sys_id": self.ids[RAVI[0]], "user_name": RAVI[0], "active": "true", "manager": ""},
        ]
        self.group_id = hid("group")
        self.tables = {
            "sys_user": users,
            "sys_user_group": [{"sys_id": self.group_id, "name": "Cloud Infra"}],
            "sc_cat_item": [{"sys_id": self.item_id, "name": "Open Inbound Port", "active": "true",
                             "flow_designer_flow": hid("flow-old"), "workflow": "", "category": hid("cat")}],
            "sys_dictionary": [
                {"name": "sc_cat_item", "element": "flow_designer_flow", "internal_type": "reference", "reference": "sys_hub_flow"},
                {"name": "sc_cat_item", "element": "workflow", "internal_type": "reference", "reference": "wf_workflow"},
                {"name": "sc_cat_item", "element": "category", "internal_type": "reference", "reference": "sc_category"},
            ],
            "sys_hub_flow": [
                {"sys_id": hid("flow-old"), "name": "Legacy Flow", "active": "true", "status": "published"},
                {"sys_id": self.target_flow_id, "name": "IntentGuard Open Inbound Port", "active": "true", "status": "published"},
            ],
            "wf_workflow": [],
            "item_option_new": [], "question_choice": [], "sc_item_option": [], "sc_item_option_mtom": [],
            "sc_req_item": [], "sc_request": [], "sysapproval_approver": [], "sys_audit": [], "sys_journal_field": [],
            "sys_attachment": [], "sys_audit_delete": [],
        }  # fmt: skip
        for name, kind in (("server", "6"), ("port", "6"), ("protocol", "5"), ("source_ip_range", "6"), ("justification", "2")):
            self.tables["item_option_new"].append({"sys_id": hid(f"var-{name}"), "name": name, "type": kind, "cat_item": self.item_id})
        for value in ("TCP", "UDP"):
            self.tables["question_choice"].append({"sys_id": hid(f"choice-{value}"), "question": hid("var-protocol"), "value": value, "text": value})
        self.add_flow_internals()
        # An existing ticket of the user's with a stray u_ig_state, which is not a test ticket.
        self.stray_ritm = self._ritm("RITM0010003", self.ids[ANITA[0]], f"Request an inbound port {SECRET_TEXT}", u_ig_state="test")

    # ----- flow internals (for flowcheck) -----

    EXECUTION = "82874b003efc531016dc7df79817d487"

    def add_flow_internals(self) -> None:
        """A flow that was changed after publishing: the draft has Wait For Condition and Ask For Approval, the
        published snapshot does not, and the last run finished in a second. Mirrors what flowcheck must reveal."""
        t = self.tables
        self.snap_pub, self.snap_latest = hid("snap-pub"), hid("snap-latest")
        classes = {"sys_hub_flow": "sys_metadata", "sys_hub_flow_snapshot": "", "sys_hub_action_instance_v2": "",
                   "sys_hub_flow_logic_instance_v2": "", "sys_hub_action_type_definition": "",
                   "sys_hub_flow_logic_definition": "", "sys_flow_context": "", "sys_flow_log": "", "sys_flow_other": "",
                   "sys_metadata": "", "sc_cat_item": ""}  # fmt: skip
        t["sys_db_object"] = [{"name": n, "super_class.name": sup} for n, sup in classes.items()]
        cols = {
            "sys_metadata": [("sys_created_on", ""), ("sys_updated_on", ""), ("sys_updated_by", "")],
            "sys_hub_flow": [("sys_id", ""), ("name", ""), ("status", ""), ("active", ""), ("master_snapshot", "sys_hub_flow_snapshot"),
                             ("latest_snapshot", "sys_hub_flow_snapshot")],  # fmt: skip
            "sc_cat_item": [("sys_id", ""), ("name", ""), ("flow_designer_flow", "sys_hub_flow")],
            "sys_hub_flow_snapshot": [("sys_id", ""), ("name", ""), ("status", ""), ("sys_created_on", "")],
            "sys_hub_action_instance_v2": [("sys_id", ""), ("flow", "sys_hub_flow"), ("order", ""), ("action_type", "sys_hub_action_type_definition")],
            "sys_hub_flow_logic_instance_v2": [("sys_id", ""), ("flow", "sys_hub_flow"), ("order", ""), ("flow_logic_definition", "sys_hub_flow_logic_definition")],
            "sys_hub_action_type_definition": [("sys_id", ""), ("name", "")],
            "sys_hub_flow_logic_definition": [("sys_id", ""), ("name", "")],
            "sys_flow_context": [("sys_id", ""), ("flow", "sys_hub_flow"), ("name", ""), ("state", ""), ("error_message", ""), ("run_time", ""), ("sys_created_on", "")],
            "sys_flow_log": [("sys_id", ""), ("context", "sys_flow_context"), ("order", ""), ("name", ""), ("state", ""), ("error_message", ""), ("sys_created_on", "")],
            "sys_flow_other": [("sys_id", ""), ("context", "sys_flow_context")],
        }  # fmt: skip
        for table, columns in cols.items():
            t.setdefault(table, [])
            for element, reference in columns:
                t["sys_dictionary"].append({"name": table, "element": element, "internal_type": "reference" if reference else "string", "reference": reference})
        t["sys_hub_flow"] = [{"sys_id": self.target_flow_id, "name": "IntentGuard Open Inbound Port", "status": "draft", "active": "true",
                              "master_snapshot": self.snap_pub, "latest_snapshot": self.snap_latest, "sys_updated_on": "2026-11-22 10:00:00",
                              "sys_updated_by": "admin"}] + [r for r in t["sys_hub_flow"] if r["name"] != "IntentGuard Open Inbound Port"]  # fmt: skip
        t["sys_hub_flow_snapshot"] = [{"sys_id": self.snap_pub, "name": "IntentGuard Open Inbound Port", "status": "published", "sys_created_on": "2026-11-21 09:00:00"},
                                      {"sys_id": self.snap_latest, "name": "IntentGuard Open Inbound Port", "status": "draft", "sys_created_on": "2026-11-22 10:00:00"}]  # fmt: skip
        for n, name in enumerate(("Look Up Record", "Update Record", "Ask For Approval"), 1):
            t["sys_hub_action_type_definition"].append({"sys_id": hid(f"atype-{name}"), "name": name})
        t["sys_hub_flow_logic_definition"].append({"sys_id": hid("ldef-wait"), "name": "Wait For Condition"})
        self.add_instance("sys_hub_action_instance_v2", self.snap_pub, 100, hid("atype-Look Up Record"), "action_type")
        self.add_instance("sys_hub_action_instance_v2", self.snap_pub, 200, hid("atype-Update Record"), "action_type")
        self.add_instance("sys_hub_action_instance_v2", self.target_flow_id, 100, hid("atype-Look Up Record"), "action_type")
        self.add_instance("sys_hub_flow_logic_instance_v2", self.target_flow_id, 200, hid("ldef-wait"), "flow_logic_definition")
        self.add_instance("sys_hub_action_instance_v2", self.target_flow_id, 300, hid("atype-Ask For Approval"), "action_type")
        for n in range(1, 5):
            self.tables["sys_flow_context"].append({
                "sys_id": self.EXECUTION if n == 4 else hid(f"ctx-{n}"), "flow": self.target_flow_id, "name": "IntentGuard Open Inbound Port",
                "state": "COMPLETE", "error_message": "", "run_time": f"{n}", "sys_created_on": f"2026-11-22 11:0{n}:00"})  # fmt: skip
        for n, name in enumerate(("Look Up Record", "Update Record"), 1):
            self.tables["sys_flow_log"].append({"sys_id": hid(f"log-{n}"), "context": self.EXECUTION, "order": str(n), "name": name,
                                                "state": "COMPLETE", "error_message": "", "sys_created_on": f"2026-11-22 11:04:0{n}"})  # fmt: skip

    def add_instance(self, table: str, flow: str, order: int, type_id: str, type_column: str) -> None:
        self.tables[table].append({"sys_id": hid(f"{table}-{flow}-{order}"), "flow": flow, "order": str(order), type_column: type_id})

    # ----- data helpers -----

    def _ritm(self, number: str, user_id: str, short: str, *, u_ig_state: str = "", group: str = "", request: str | None = None) -> dict:
        request_id = request or hid(f"req-{number}")
        if not any(r["sys_id"] == request_id for r in self.tables["sc_request"]):
            self.tables["sc_request"].append({"sys_id": request_id, "opened_by": user_id, "sys_created_on": CREATED})
        row = {
            "sys_id": hid(f"ritm-{number}"), "number": number, "request": request_id, "cat_item": self.item_id,
            "opened_by": user_id, "requested_for": user_id, "assignment_group": group, "state": "1", "active": "true",
            "u_ig_state": u_ig_state, "u_proposed_intent": "", "u_intent_hash": "", "sys_created_on": CREATED,
            "short_description": short, "description": f"description {SECRET_TEXT}",
        }  # fmt: skip
        self.tables["sc_req_item"].append(row)
        return row

    def row(self, table: str, sys_id: str) -> dict:
        return next(r for r in self.tables[table] if r["sys_id"] == sys_id)

    def add_variable_rows(self, ritm: dict, variables: dict[str, str]) -> None:
        for name, value in variables.items():
            definition = hid(f"var-{name}")
            option = hid(f"opt-{ritm['number']}-{name}")
            self.tables["sc_item_option"].append({
                "sys_id": option, "value": value, "item_option_new": definition, "sys_created_on": CREATED,
                "sys_updated_on": CREATED, "sys_updated_by": "x", "sys_mod_count": "0"})  # fmt: skip
            self.tables["sc_item_option_mtom"].append({
                "sys_id": hid(f"mtom-{option}"), "request_item": ritm["sys_id"], "sc_item_option": option,
                "sys_created_on": CREATED, "sys_created_by": "x"})  # fmt: skip

    def add_approval(self, ritm: dict, approver_id: str) -> dict:
        row = {"sys_id": hid(f"apr-{ritm['number']}-{approver_id}"), "sysapproval": ritm["sys_id"], "approver": approver_id,
               "state": "requested", "sys_created_on": CREATED, "sys_created_by": "system", "sys_updated_on": CREATED,
               "sys_updated_by": "system", "sys_mod_count": "0"}  # fmt: skip
        self.tables["sysapproval_approver"].append(row)
        return row

    def make_test_ticket(self, number: str, *, user: str = ANITA[0], short: str = "[IG-TEST] open 443", intent: bool = False,
                         variables: dict | None = None, approval: bool = True, flow: bool = False) -> dict:
        """What `order-benign` would have produced, without going through the tool. With `flow=True` the approval
        record is created by the (modelled) flow only when the agent writes the intent, as on the real instance."""
        ritm = self._ritm(number, self.ids[user], short, group=self.group_id)
        self.add_variable_rows(ritm, variables or {"server": "sg-web", "port": "443", "protocol": "TCP",
                                                   "source_ip_range": "10.20.0.0/16", "justification": f"j {SECRET_TEXT}"})  # fmt: skip
        if approval:
            self.add_approval(ritm, self.ids[RAVI[0]])
        if flow:
            self.flow_waiting.add(ritm["sys_id"])
        if intent:
            ritm["u_proposed_intent"] = "{}"
        return ritm

    # ----- the writes -----

    def _journal_display(self, sys_id: str) -> str:
        entries = sorted((r for r in self.tables["sys_journal_field"] if r["element_id"] == sys_id and r["element"] == "work_notes"),
                         key=lambda r: r["sys_created_on"])  # fmt: skip
        return "".join(f"{r['sys_created_on']} - {r['sys_created_by']} (Work notes)\n{r['value']}\n\n" for r in entries)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            response = super()._handle(request)
            fields = request.url.params.get("sysparm_fields", "")
            if response.status_code == 200 and request.url.path.split("/")[-1] == "sc_req_item" and "work_notes" in fields.split(","):
                body = response.json()
                shown = request.url.params.get("sysparm_display_value") in ("true", "all")
                wanted = re.search(r"sys_id=([0-9a-f]{32})", request.url.params.get("sysparm_query", ""))
                for row in body["result"]:  # a journal field is empty unless display values are asked for
                    row["work_notes"] = self._journal_display(wanted.group(1)) if shown and wanted else ""
                return httpx.Response(200, json=body, headers=response.headers)
            return response
        user = self._user(request)
        cookie_user = self._session_user(request)
        user = cookie_user or user
        self.requests.append((request.method, request.url.path, user or ""))
        if user is None:
            return httpx.Response(401, json={"error": {"message": "User Not Authenticated"}})
        body = json.loads(request.content) if request.content else {}
        self.writes.append({"method": request.method, "path": request.url.path, "user": user, "body": body})
        parts = request.url.path.strip("/").split("/")
        if request.method == "POST" and parts[:4] == ["api", "sn_sc", "servicecatalog", "items"]:
            return self._order(user, body)
        table, sys_id = parts[3], parts[4]
        rows = self.tables.get(table, [])
        row = next((r for r in rows if r["sys_id"] == sys_id), None)
        if row is None:
            return httpx.Response(404, json={"error": {"message": "No Record found"}})
        if request.method == "PATCH":
            if not self._may_patch(user, table, row, body):
                return httpx.Response(403, json={"error": {"message": "Insufficient rights"}})
            if self.drop_writes:
                return httpx.Response(200, json={"result": row})
            at = self.agent_at if user == AGENT[0] else NOW
            body = dict(body)
            audited = [name for name in body if table == "sc_req_item" and name in AUDITED_RITM_FIELDS]
            if table == "sc_req_item" and "work_notes" in body:  # a journal field: it adds an entry, it is not stored
                self.tables["sys_journal_field"].append({"sys_id": hid(f"jn-{len(self.tables['sys_journal_field'])}"), "element_id": sys_id,
                                                         "element": "work_notes", "value": body.pop("work_notes"),
                                                         "sys_created_by": user, "sys_created_on": at})  # fmt: skip
            if table == "sc_req_item" and "comments" in body:  # a customer-visible comment: a journal entry too
                self.tables["sys_journal_field"].append({"sys_id": hid(f"jc-{len(self.tables['sys_journal_field'])}"), "element_id": sys_id,
                                                         "element": "comments", "value": body.pop("comments"),
                                                         "sys_created_by": user, "sys_created_on": at})  # fmt: skip
            for name in audited:  # the value of a work note is never put in the audit row
                self.tables["sys_audit"].append({"sys_id": hid(f"au-{len(self.tables['sys_audit'])}"), "tablename": table,
                                                 "documentkey": sys_id, "fieldname": name, "newvalue": "" if name == "work_notes" else body[name],
                                                 "user": user, "sys_created_on": at})  # fmt: skip
            row.update(body)
            row.update(self.override)
            if table == "sc_req_item" and "u_proposed_intent" in body and sys_id in self.flow_waiting:
                self.flow_waiting.discard(sys_id)  # the flow waited for the intent, then asks the manager
                created = self.add_approval(row, self.ids[RAVI[0]])
                created["sys_created_on"] = created["sys_updated_on"] = "2026-11-22 11:30:01"
            row["sys_mod_count"] = str(int(row.get("sys_mod_count", "0")) + 1)
            row["sys_updated_by"] = user
            row["sys_updated_on"] = at
            if table == "sysapproval_approver" and "state" in body:
                self.tables["sys_audit"].append({"sys_id": hid(f"aud-{len(self.tables['sys_audit'])}"), "tablename": table,
                                                 "documentkey": sys_id, "fieldname": "state", "newvalue": body["state"],
                                                 "user": user, "sys_created_on": NOW})  # fmt: skip
            return httpx.Response(200, json={"result": row})
        if request.method == "DELETE":
            if user != ADMIN[0]:
                return httpx.Response(403, json={"error": {"message": "Insufficient rights"}})
            rows.remove(row)
            return httpx.Response(204)
        return httpx.Response(405)

    def _may_patch(self, user: str, table: str, row: dict, body: dict) -> bool:
        if user == ADMIN[0]:
            return True
        if user == AGENT[0]:
            return table == "sc_req_item" and set(body) <= AGENT_FIELDS
        if table == "sysapproval_approver":
            return row["approver"] == self.ids.get(user)
        if table == "sc_req_item" and set(body) == {"comments"}:  # a requester may comment on their own ticket
            return row.get("opened_by") == self.ids.get(user)
        return False

    def _order(self, user: str, body: dict) -> httpx.Response:
        if user != ANITA[0]:
            return httpx.Response(403, json={"error": {"message": "Insufficient rights"}})
        self.counter += 1
        number = f"RITM00{self.counter:05d}"
        user_id = self.ids[user]
        item = self.row("sc_cat_item", self.item_id)
        linked = item["flow_designer_flow"] == self.target_flow_id
        ritm = self._ritm(number, user_id, f"Request an inbound port {SECRET_TEXT}", group=self.group_id if linked else "")
        self.add_variable_rows(ritm, body["variables"])
        if linked:
            self.add_approval(ritm, self.ids[RAVI[0]])
        return httpx.Response(200, json={"result": {"sys_id": ritm["request"], "number": f"REQ{self.counter}",
                                                    "request_number": f"REQ{self.counter}", "request_id": ritm["request"],
                                                    "table": "sc_request"}})  # fmt: skip
