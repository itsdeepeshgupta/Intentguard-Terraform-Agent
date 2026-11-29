"""The portal's view of ServiceNow: the demo backends plus the lists the pages need. Reads and writes go through
servicenow/live.py (transport guard and record guard); only [IG-TEST] tickets are ever listed, read or written."""

from __future__ import annotations

from dataclasses import dataclass

from demo.service import LiveBackend, MockBackend
from intentguard.ticket_source import ApprovalState, IGState
from intentguard.ticket_source.states import can_transition
from servicenow.live import MARKER


@dataclass(frozen=True)
class RequestRow:
    number: str
    sys_id: str
    short: str  # the short description of OUR ticket: still shown escaped, never as markup


class PortalLive(LiveBackend):
    def list_requests(self) -> list[RequestRow]:
        live = self._live
        requester = live.user(self._settings.requester_username)
        rows = live.get("sc_req_item", live.s.agent, f"short_descriptionSTARTSWITH{MARKER}^requested_for={requester['sys_id']}", "sys_id,number,short_description", limit=50)
        mine = [RequestRow(r["number"], r["sys_id"], str(r["short_description"])) for r in rows if str(r.get("short_description", "")).startswith(MARKER)]
        return sorted(mine, key=lambda r: r.number, reverse=True)

    def pending_approvals(self) -> list[RequestRow]:
        live = self._live
        approver = live.user(self._settings.approver_username)
        requester = live.user(self._settings.requester_username)
        records = live.get("sysapproval_approver", live.s.require("admin"), f"approver={approver['sys_id']}^state=requested", "sys_id,sysapproval", limit=50)
        out = []
        for record in records:
            for r in live.get("sc_req_item", live.s.agent, f"sys_id={record['sysapproval']}^requested_for={requester['sys_id']}", "sys_id,number,short_description", limit=2):
                if str(r.get("short_description", "")).startswith(MARKER):  # another ticket's text is never read
                    out.append(RequestRow(r["number"], r["sys_id"], str(r["short_description"])))
        return sorted(out, key=lambda r: r.number, reverse=True)

    def ig_state(self, number: str) -> IGState | None:
        return self._live.vetted_ticket(number)[1].ig_state

    def set_state(self, number: str, state: IGState) -> None:
        """Move the ticket along the allowed state graph as the agent account (u_ig_state and the RITM state). A move that the
        graph does not allow is refused by the adapter; a move to the state the ticket is already in does nothing."""
        ref, ticket = self._live.vetted_ticket(number)
        if ticket.ig_state == state:
            return
        self._live.tickets.set_state(ref, state)

    def decide(self, number: str, approve: bool) -> None:
        self._live.vetted_ticket(number)
        (self._live.approve(number, False) if approve else self._live.reject(number))


class PortalMock(MockBackend):
    """The rehearsal backend (DEMO DATA): everything in memory."""

    def list_requests(self) -> list[RequestRow]:
        return sorted((RequestRow(n, r["sys_id"], f"{MARKER} open {r['variables']['port']}") for n, r in self._tickets.items()), key=lambda r: r.number, reverse=True)

    def pending_approvals(self) -> list[RequestRow]:
        return [row for row in self.list_requests() if self._tickets[row.number]["approval"] == "requested"]

    def write_intent(self, number: str, intent) -> None:
        super().write_intent(number, intent)
        self._tickets[number]["ig_state"] = IGState.PROPOSED

    def ig_state(self, number: str) -> IGState | None:
        return self._rec(number).get("ig_state")

    def set_state(self, number: str, state: IGState) -> None:
        r = self._rec(number)
        current = r.get("ig_state")
        if current == state:
            return
        if not can_transition(current, state):
            raise ValueError("transition not allowed")
        r["ig_state"] = state
        self.writes.append("state")

    def decide(self, number: str, approve: bool) -> None:
        self.human_decides(number, approve)


def approval_state(evidence) -> str | None:
    """requested, approved or rejected from the approval record (never from text)."""
    if not evidence.approvals:
        return None
    state = evidence.approvals[0].state
    return {ApprovalState.APPROVED: "approved", ApprovalState.REJECTED: "rejected"}.get(state, "requested")
