"""A fake ServiceNow instance filled from the same JSON fixtures MockTickets uses, plus the Harness for it.

This lets the shared contract suite run against ServiceNowTickets without a network. It proves the adapter reads
the right tables and interprets them correctly; it cannot prove that a real instance answers the same way
(that is what the integration run against the PDI is for).

Fixture ids that are not 32 hex characters are mapped to a deterministic 32-hex id, because the adapter refuses
anything else in a query.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from intentguard.config import Settings
from intentguard.ticket_source import ApprovalState, TicketRef, TicketSource
from intentguard.ticket_source.servicenow import ServiceNowTickets
from tests.contract.harness import FIXTURES_DIR, SCENARIOS
from tests.unit.fake_live import LiveFake
from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE

URL = "https://dev12345.service-now.com"
_HEX = re.compile(r"[0-9a-f]{32}")


def sid(value: str) -> str:
    return value if _HEX.fullmatch(value) else hashlib.md5(value.encode()).hexdigest()


def fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def settings(*, evidence=EVIDENCE) -> Settings:
    return Settings(
        instance_url=URL, username=AGENT[0], password=AGENT[1],
        evidence_username=evidence[0] if evidence else "", evidence_password=evidence[1] if evidence else "",
    )  # fmt: skip


class World(LiveFake):
    """The writable fake (LiveFake) with its ticket tables replaced by the ones filled from tests/fixtures/tickets."""

    def __init__(self) -> None:
        super().__init__()
        t = self.tables
        for name in ("sc_req_item", "sc_request", "sc_item_option", "sc_item_option_mtom", "item_option_new",
                     "sysapproval_approver", "sys_journal_field", "sys_attachment", "sys_audit",
                     "sys_audit_delete", "sc_cat_item", "sys_user_group", "sys_user"):  # fmt: skip
            t[name] = []
        self.scenarios: dict[str, TicketRef] = {}
        self._counter = 0
        for path in sorted(FIXTURES_DIR.glob("*.json")):
            self._load(json.loads(path.read_text(encoding="utf-8")))
        # Noise that must never leak into any ticket: another ticket's rows and an unrelated deletion.
        other = sid("some-other-ritm")
        t["sys_audit"].append(self.audit("sc_req_item", other, "u_ig_state", "someone", "2026-11-20 10:00:00"))
        t["sys_journal_field"].append(self.journal(other, "comments", "someone", "2026-11-20 10:00:01", "x"))
        t["sys_audit_delete"].append(self.deletion(sid("other-att"), other, "someone", "2026-11-20 10:00:02"))

    # ----- row builders -----

    def next_id(self, label: str) -> str:
        self._counter += 1
        return sid(f"{label}-{self._counter}")

    def audit(self, table, key, field, user, at, newvalue="x") -> dict:
        return {"sys_id": self.next_id("aud"), "tablename": table, "documentkey": key, "fieldname": field,
                "newvalue": newvalue, "user": user, "sys_created_on": at}  # fmt: skip

    def journal(self, element_id, element, user, at, value) -> dict:
        return {"sys_id": self.next_id("jrn"), "element_id": element_id, "element": element, "name": "task",
                "value": value, "sys_created_by": user, "sys_created_on": at}  # fmt: skip

    def deletion(self, att_id, table_sys_id, user, at) -> dict:
        payload = (f'<?xml version="1.0" encoding="UTF-8"?><record_update table="sys_attachment"><sys_attachment '
                   f'action="DELETE"><sys_id>{att_id}</sys_id><table_sys_id>{table_sys_id}</table_sys_id>'
                   f"<file_name>secret-name.png</file_name></sys_attachment></record_update>")
        return {"sys_id": self.next_id("del"), "tablename": "sys_attachment", "documentkey": att_id,
                "payload": payload, "sys_created_by": user, "sys_created_on": at}  # fmt: skip

    # ----- loading fixtures -----

    def _load(self, data: dict) -> None:
        t, scenario, ticket = self.tables, data["scenario"], data["ticket"]
        uid = lambda user_id: sid(f"{scenario}/{user_id}")  # noqa: E731
        created = datetime.fromisoformat(ticket["created_at"])
        for user in data["users"]:
            t["sys_user"].append({
                "sys_id": uid(user["sys_id"]), "user_name": user["user_name"], "active": str(user["active"]).lower(),
                "manager": uid(user["manager"]) if user["manager"] else "", "locked_out": "false",
                "sys_created_on": "2026-01-01 00:00:00",
            })  # fmt: skip
        item = next((r for r in t["sc_cat_item"] if r["name"] == ticket["catalog_item"]), None)
        if item is None:
            item = {"sys_id": sid("cat/" + ticket["catalog_item"]), "name": ticket["catalog_item"], "active": "true"}
            t["sc_cat_item"].append(item)
        group = next((r for r in t["sys_user_group"] if r["name"] == ticket["assignment_group"]), None)
        if group is None:
            group = {"sys_id": sid("grp/" + ticket["assignment_group"]), "name": ticket["assignment_group"]}
            t["sys_user_group"].append(group)
        requester = next(u["user_name"] for u in data["users"] if u["sys_id"] == ticket["opened_by"])

        ritm_id, request_id = ticket["sys_id"], ticket["request_sys_id"]
        t["sc_request"].append({"sys_id": request_id, "sys_created_on": fmt(created)})
        t["sc_req_item"].append({
            "sys_id": ritm_id, "number": ticket["number"], "request": request_id, "cat_item": item["sys_id"],
            "requested_for": uid(ticket["requested_for"]), "opened_by": uid(ticket["opened_by"]),
            "assignment_group": group["sys_id"], "state": str(ticket["ritm_state"]), "active": "true",
            "u_ig_state": ticket["ig_state"] or "", "u_proposed_intent": "", "u_intent_hash": "",
            "sys_created_on": fmt(created), "short_description": ticket["untrusted_text"]["short_description"],
            "description": ticket["untrusted_text"]["description"],
        })  # fmt: skip
        variables = {**ticket["variables"]}
        for name, value in variables.items():
            self._variable(scenario, ritm_id, name, value, "6", created, requester)
        self._variable(scenario, ritm_id, "justification", ticket["untrusted_text"]["justification"], "2", created, requester)

        for approval in data["approvals"]:
            decided = datetime.fromisoformat(approval["decided_at"]) if approval["decided_at"] else None
            row = {
                "sys_id": sid(approval["sys_id"]), "sysapproval": ritm_id, "approver": uid(approval["approver"]),
                "state": approval["state"], "sys_created_on": fmt(created), "sys_created_by": "system",
                "sys_updated_on": fmt(decided or created), "sys_updated_by": approval["decided_by"] or "system",
                "sys_mod_count": "1" if decided else "0",
            }  # fmt: skip
            t["sysapproval_approver"].append(row)
            if decided:
                t["sys_audit"].append(self.audit("sysapproval_approver", row["sys_id"], "state", approval["decided_by"],
                                                 fmt(decided), approval["state"]))  # fmt: skip

        for event in data["events"]:
            self._event(ritm_id, request_id, event)

    def _variable(self, scenario, ritm_id, name, value, kind, created, requester) -> None:
        t = self.tables
        definition = sid(f"def/{scenario}/{name}")
        option = sid(f"opt/{scenario}/{name}")
        t["item_option_new"].append({"sys_id": definition, "name": name, "question_text": name, "type": kind})
        t["sc_item_option"].append({
            "sys_id": option, "value": value, "item_option_new": definition, "sys_created_on": fmt(created),
            "sys_updated_on": fmt(created), "sys_updated_by": requester, "sys_mod_count": "0",
        })  # fmt: skip
        t["sc_item_option_mtom"].append({
            "sys_id": sid(f"mtom/{scenario}/{name}"), "request_item": ritm_id, "sc_item_option": option,
            "sys_created_on": fmt(created), "sys_created_by": requester,
        })  # fmt: skip

    def _event(self, ritm_id, request_id, event) -> None:
        t, at, by, kind = self.tables, fmt(datetime.fromisoformat(event["at"])), event["by"], event["kind"]
        record = sid(event["record_sys_id"])
        if kind in ("comment", "work_note"):
            t["sys_journal_field"].append(self.journal(record, "comments" if kind == "comment" else "work_notes", by, at, event.get("text", "")))  # fmt: skip
        elif kind == "attachment":
            self.add_attachment(record, ritm_id, by, at)
        elif kind == "field":
            t["sys_audit"].append(self.audit(event["table"], record, event["field"], by, at))
        else:
            raise AssertionError(f"fixture event kind {kind} is not supported by the fake world")

    def add_attachment(self, att_id, table_sys_id, by, at) -> None:
        self.tables["sys_attachment"].append({
            "sys_id": att_id, "table_sys_id": table_sys_id, "table_name": "sc_req_item", "file_name": "secret-name.png",
            "sys_created_by": by, "sys_created_on": at,
        })  # fmt: skip

    def row(self, table: str, sys_id: str) -> dict:
        return next(r for r in self.tables[table] if r["sys_id"] == sys_id)


class _SteppingClock:
    def __init__(self) -> None:
        self._now = datetime(2026, 11, 20, 11, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self._now += timedelta(seconds=1)
        return self._now


class SnowHarness:
    """Harness (see tests/contract/harness.py) over World. The world's rows are what the instance would hold."""

    name = "servicenow-fake"
    controls_time = True
    supports_intent_write = False  # no write path of the adapter touches u_proposed_intent

    def __init__(self, *, evidence=EVIDENCE) -> None:
        self.agent_user = AGENT[0]
        self.world = World()
        self.source: TicketSource = ServiceNowTickets(settings(evidence=evidence), transport=self.world.transport())
        self._refs = {
            name: TicketRef(sys_id=sid(self._ritm_of(name)["sys_id"]), number=self._ritm_of(name)["number"])
            for name in SCENARIOS
        }

    def _ritm_of(self, name: str) -> dict:
        data = json.loads((FIXTURES_DIR / f"{name}.json").read_text(encoding="utf-8"))
        return data["ticket"]

    def scenario(self, name: str) -> TicketRef:
        return self._refs[name]

    def _request_of(self, ref: TicketRef) -> str:
        return self.world.row("sc_req_item", ref.sys_id)["request"]

    def decided_at(self, ref):
        records = self.source.get_approval(ref).approvals
        return min(r.decided_at for r in records if r.decided_at is not None)

    def inject_comment(self, ref, *, text, at, by, on_parent=False):
        target = self._request_of(ref) if on_parent else ref.sys_id
        self.world.tables["sys_journal_field"].append(self.world.journal(target, "comments", by, fmt(at), text))

    def inject_work_note(self, ref, *, text, at, by, on_parent=False):
        target = self._request_of(ref) if on_parent else ref.sys_id
        self.world.tables["sys_journal_field"].append(self.world.journal(target, "work_notes", by, fmt(at), text))

    def inject_attachment(self, ref, *, file_name, at, by):
        att_id = self.world.next_id("att")
        self.world.add_attachment(att_id, ref.sys_id, by, fmt(at))
        return att_id

    def inject_attachment_deletion(self, ref, *, attachment_sys_id, at, by):
        tables = self.world.tables
        tables["sys_attachment"] = [r for r in tables["sys_attachment"] if r["sys_id"] != attachment_sys_id]
        tables["sys_audit_delete"].append(self.world.deletion(attachment_sys_id, ref.sys_id, by, fmt(at)))

    def inject_variable_change(self, ref, *, name, value, at, by):
        option = self.world.row("sc_item_option", self._option_id(ref, name))
        option.update(value=value, sys_updated_on=fmt(at), sys_updated_by=by,
                      sys_mod_count=str(int(option["sys_mod_count"]) + 1))  # fmt: skip
        self.world.tables["sys_audit"].append(self.world.audit("sc_item_option", option["sys_id"], "value", by, fmt(at), value))

    def _option_id(self, ref, name) -> str:
        for link in self.world.tables["sc_item_option_mtom"]:
            if link["request_item"] == ref.sys_id:
                option = self.world.row("sc_item_option", link["sc_item_option"])
                if self.world.row("item_option_new", option["item_option_new"])["name"] == name:
                    return option["sys_id"]
        raise AssertionError("no such variable")

    def inject_approval_change(self, ref, *, approval_sys_id, at, by, field_name="comments", new_state: ApprovalState | None = None):
        row = self.world.row("sysapproval_approver", sid(approval_sys_id))
        if new_state is not None:
            row["state"] = new_state.value
            field_name = "state"
        row.update(sys_updated_on=fmt(at), sys_updated_by=by, sys_mod_count=str(int(row["sys_mod_count"]) + 1))
        self.world.tables["sys_audit"].append(self.world.audit(
            "sysapproval_approver", row["sys_id"], field_name, by, fmt(at), new_state.value if new_state else "x"))  # fmt: skip

    def inject_intent(self, ref, text, *, at=None, by=None):
        self.world.row("sc_req_item", ref.sys_id)["u_proposed_intent"] = text
        if at is not None:
            self.world.tables["sys_audit"].append(self.world.audit("sc_req_item", ref.sys_id, "u_proposed_intent", by or self.agent_user, fmt(at)))

    def inject_field_change(self, ref, *, field_name, at, by):
        self.world.tables["sys_audit"].append(self.world.audit("sc_req_item", ref.sys_id, field_name, by, fmt(at)))

    def customer_visible_comments(self, ref):
        return [r["value"] for r in self.world.tables["sys_journal_field"]
                if r["element_id"] == ref.sys_id and r["element"] == "comments"]  # fmt: skip

    def work_notes(self, ref):
        return [r["value"] for r in self.world.tables["sys_journal_field"]
                if r["element_id"] == ref.sys_id and r["element"] == "work_notes"]  # fmt: skip

    def ritm_state(self, ref):
        return int(self.world.row("sc_req_item", ref.sys_id)["state"])
