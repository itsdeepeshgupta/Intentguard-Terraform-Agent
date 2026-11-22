"""ServiceNowTickets write paths (Session 4c) against the writable fake. The shared contract suite covers what must
match MockTickets; these tests cover what is specific to the real adapter: which account writes, what it may write,
read-back, the guards, and how its writes look to the post-approval rules."""

import ast
import itertools
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from intentguard.config import Settings
from intentguard.ticket_source import ChangeKind, IGState, InvalidTransitionError, Ticket, TicketNotFoundError, TicketRef
from intentguard.ticket_source.errors import TicketSourceError, TransportError
from intentguard.ticket_source.servicenow import AGENT_WRITE_FIELDS, ServiceNowTickets
from intentguard.ticket_source.states import can_transition, ritm_state_for
from intentguard.verifier.post_approval import approver_of_record, blocking_events
from tests.contract.snow_world import URL, SnowHarness
from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE

STATES = [None, *IGState]


@pytest.fixture
def h():
    return SnowHarness()


def writes(h):
    return h.world.writes


def set_row_state(h, ref, state):
    h.world.row("sc_req_item", ref.sys_id)["u_ig_state"] = state.value if state else ""


def after_decision(h, ref):
    return h.source.get_changes_since(ref, h.decided_at(ref))


def blocking(h, ref):
    events = after_decision(h, ref)
    approver = approver_of_record(h.source.get_approval(ref))
    return blocking_events(events, decided_at=h.decided_at(ref), approver_user_name=approver, agent_user_name=h.agent_user)


# ----- set_state: the same graph as the Mock -----


@pytest.mark.parametrize("current,new", list(itertools.product(STATES, IGState)))
def test_every_transition_is_allowed_exactly_when_the_state_graph_allows_it(h, current, new):
    ref = h.scenario("benign_sg_port")
    set_row_state(h, ref, current)
    if can_transition(current, new):
        h.source.set_state(ref, new)
        assert h.source.get_ticket(ref).ig_state is new
    else:
        with pytest.raises(InvalidTransitionError):
            h.source.set_state(ref, new)
        assert h.source.get_ticket(ref).ig_state is current
        assert writes(h) == []  # a refused transition sends nothing


@pytest.mark.parametrize("state,rejected,ritm", [(IGState.PROPOSED, False, 2), (IGState.BLOCKED, False, -5), (IGState.CLOSED, False, 3), (IGState.CLOSED, True, 4)])
def test_set_state_writes_the_state_and_the_mapped_ritm_state_in_one_request(h, state, rejected, ritm):
    ref = h.scenario("benign_sg_port")
    if state is not IGState.PROPOSED:
        h.source.set_state(ref, IGState.PROPOSED)
        writes(h).clear()
    h.source.set_state(ref, state, rejected=rejected)
    (write,) = writes(h)
    assert write["body"] == {"u_ig_state": state.value, "state": str(ritm)} and ritm_state_for(state, rejected=rejected) == ritm
    assert h.ritm_state(ref) == ritm


def test_set_state_rejects_a_value_that_is_not_an_ig_state(h):
    with pytest.raises(ValueError):
        h.source.set_state(h.scenario("benign_sg_port"), "proposed")
    assert writes(h) == []


def test_a_stray_stored_state_is_refused_before_any_write(h):
    ref = h.scenario("benign_sg_port")
    h.world.row("sc_req_item", ref.sys_id)["u_ig_state"] = "test"
    with pytest.raises(TicketSourceError, match="u_ig_state"):
        h.source.set_state(ref, IGState.PROPOSED)
    assert writes(h) == []


def test_the_task_names_are_the_same_methods(h):
    ref = h.scenario("benign_sg_port")
    h.source.set_ig_state(ref, IGState.PROPOSED)
    h.source.post_result(ref, "IntentGuard: proposed.")
    ticket = h.source.get_ticket(ref)
    assert ticket.ig_state is IGState.PROPOSED
    h.source.set_ig_state(ticket, IGState.BLOCKED)  # a Ticket is accepted as well as a ref
    assert h.source.get_ticket(ref).ig_state is IGState.BLOCKED
    assert h.work_notes(ref)[-1] == "IntentGuard: proposed."


# ----- Which account writes -----


def all_writes(h, ref):
    h.source.set_state(ref, IGState.PROPOSED)
    h.source.write_intent_hash(ref, "a" * 64)
    h.source.add_work_note(ref, "IntentGuard: a note.")
    h.source.set_state(ref, IGState.BLOCKED, rejected=False)


def test_every_write_is_made_by_the_agent_account_and_never_by_evidence_or_admin(h):
    ref = h.scenario("benign_sg_port")
    all_writes(h, ref)
    assert writes(h) and {w["user"] for w in writes(h)} == {AGENT[0]}
    assert {w["method"] for w in writes(h)} == {"PATCH"}
    for user in (EVIDENCE[0], ADMIN[0]):
        assert user not in {w["user"] for w in writes(h)}
    assert [u for _, _, u in h.world.requests if u in (EVIDENCE[0], ADMIN[0])] == []  # a write path never even reads with them


def test_writes_go_to_one_table_only(h):
    ref = h.scenario("benign_sg_port")
    all_writes(h, ref)
    assert {w["path"].split("/")[4] for w in writes(h)} == {"sc_req_item"}


def test_a_write_by_the_wrong_account_is_refused_by_the_instance_and_stores_nothing():
    """The evidence account may not write (the instance answers 403). The adapter reports it and stores nothing."""
    h = SnowHarness()
    wrong = Settings(instance_url=URL, username=EVIDENCE[0], password=EVIDENCE[1])
    source = ServiceNowTickets(wrong, transport=h.world.transport())
    ref = h.scenario("benign_sg_port")
    for call in (lambda: source.set_state(ref, IGState.PROPOSED), lambda: source.write_intent_hash(ref, "a" * 64),
                 lambda: source.add_work_note(ref, "x")):  # fmt: skip
        with pytest.raises(TransportError, match="access denied \\(403\\)"):
            call()
    row = h.world.row("sc_req_item", ref.sys_id)
    assert row["u_ig_state"] == "" and row["u_intent_hash"] == "" and h.work_notes(ref) == []


def test_an_agent_that_is_denied_gets_an_error_that_names_the_account_and_no_credentials(h, monkeypatch):
    monkeypatch.setattr(h.world, "_may_patch", lambda *a: False)
    with pytest.raises(TransportError) as caught:
        h.source.set_state(h.scenario("benign_sg_port"), IGState.PROPOSED)
    text = str(caught.value)
    assert "agent account" in text and "403" in text and not any(s in text for s in (AGENT[1], EVIDENCE[1], ADMIN[1]))


def test_a_write_to_an_unknown_ticket_is_not_found_and_sends_nothing(h):
    ref = TicketRef(sys_id="0" * 32, number="RITM0000000")
    for call in (lambda: h.source.set_state(ref, IGState.PROPOSED), lambda: h.source.write_intent_hash(ref, "a" * 64),
                 lambda: h.source.add_work_note(ref, "x")):  # fmt: skip
        with pytest.raises(TicketNotFoundError):
            call()
    assert writes(h) == []


def test_a_ref_with_the_wrong_number_is_not_written_to(h):
    real = h.scenario("benign_sg_port")
    with pytest.raises(TicketNotFoundError):
        h.source.set_state(TicketRef(sys_id=real.sys_id, number="RITM0000001"), IGState.PROPOSED)
    assert writes(h) == []


# ----- Read-back -----


@pytest.mark.parametrize("write", [
    lambda s, r: s.set_state(r, IGState.PROPOSED),
    lambda s, r: s.write_intent_hash(r, "a" * 64),
    lambda s, r: s.add_work_note(r, "IntentGuard: a note."),
])  # fmt: skip
def test_a_write_the_instance_silently_drops_is_reported_not_trusted(h, write):
    h.world.drop_writes = True  # 200 OK, nothing stored
    with pytest.raises(TicketSourceError, match="read-back"):
        write(h.source, h.scenario("benign_sg_port"))


def test_a_value_changed_by_a_business_rule_is_reported_with_the_field_name_only(h):
    h.world.override = {"state": "1"}  # the instance forces the RITM state back
    with pytest.raises(TicketSourceError, match="read-back mismatch on state") as caught:
        h.source.set_state(h.scenario("benign_sg_port"), IGState.PROPOSED)
    assert "'1'" not in str(caught.value) and "2" not in str(caught.value).split("state")[-1]


def test_a_hash_changed_by_the_instance_is_reported(h):
    h.world.override = {"u_intent_hash": "f" * 64}
    with pytest.raises(TicketSourceError, match="read-back mismatch on u_intent_hash"):
        h.source.write_intent_hash(h.scenario("benign_sg_port"), "a" * 64)


def test_reading_back_asks_for_exactly_the_written_fields(h):
    seen = []
    inner = h.world.transport()

    def spy(request):
        if request.method == "GET" and "sysparm_fields" in request.url.params:
            seen.append(request.url.params["sysparm_fields"])
        return inner.handle_request(request)

    source = ServiceNowTickets(Settings(instance_url=URL, username=AGENT[0], password=AGENT[1]), transport=httpx.MockTransport(spy))
    source.set_state(h.scenario("benign_sg_port"), IGState.PROPOSED)
    assert seen[-1] == "u_ig_state,state"


def test_a_work_note_is_read_back_from_the_journal_with_display_values_and_counted(h):
    seen = []
    inner = h.world.transport()

    def spy(request):
        if request.method == "GET" and "work_notes" in request.url.params.get("sysparm_fields", ""):
            seen.append(request.url.params["sysparm_display_value"])
        return inner.handle_request(request)

    source = ServiceNowTickets(Settings(instance_url=URL, username=AGENT[0], password=AGENT[1]), transport=httpx.MockTransport(spy))
    ref = h.scenario("benign_sg_port")
    source.add_work_note(ref, "same text")
    source.add_work_note(ref, "same text")  # an identical second note must also be found, not mistaken for the first
    assert seen == ["true"] * 4 and h.work_notes(ref) == ["same text", "same text"]


# ----- What a write may touch -----


def test_the_write_allow_list_holds_only_the_agents_own_fields():
    assert AGENT_WRITE_FIELDS == {"u_ig_state", "state", "u_intent_hash", "work_notes"}
    assert not AGENT_WRITE_FIELDS & {"u_proposed_intent", "comments", "short_description", "assignment_group", "approval"}


@pytest.mark.parametrize("body", [
    {"u_proposed_intent": "{}"},
    {"u_ig_state": "proposed", "u_proposed_intent": "{}"},
    {"comments": "visible to the customer"},
    {"short_description": "x"},
    {"port": "22"},  # a catalog variable name
    {"approval": "approved"},
    {},
])  # fmt: skip
def test_the_single_write_function_refuses_anything_outside_the_allow_list(h, body):
    with pytest.raises(TicketSourceError, match="not one of the agent's own"):
        h.source._patch(h.scenario("benign_sg_port").sys_id, body)
    assert writes(h) == []


def test_write_proposed_intent_is_not_provided_and_sends_nothing(h):
    with pytest.raises(NotImplementedError):
        h.source.write_proposed_intent(h.scenario("benign_sg_port"), "{}")
    assert writes(h) == []


def test_no_write_ever_carries_the_intent_a_comment_or_a_variable(h):
    ref = h.scenario("benign_sg_port")
    variables = [dict(r) for r in h.world.tables["sc_item_option"]]
    intent_audit_rows = len([e for e in h.world.tables["sys_audit"] if e.get("fieldname") == "u_proposed_intent"])  # the fixtures have some
    all_writes(h, ref)
    keys = set().union(*(set(w["body"]) for w in writes(h)))
    assert keys <= AGENT_WRITE_FIELDS and not keys & {"u_proposed_intent", "comments"}
    assert h.world.tables["sc_item_option"] == variables  # no catalog variable changed
    assert h.world.row("sc_req_item", ref.sys_id)["u_proposed_intent"] == ""
    assert len([e for e in h.world.tables["sys_audit"] if e.get("fieldname") == "u_proposed_intent"]) == intent_audit_rows  # none added


def test_a_work_note_is_a_work_note_never_a_comment(h):
    ref = h.scenario("benign_sg_port")
    h.source.add_work_note(ref, "IntentGuard: blocked, an extra change was found.")
    (write,) = writes(h)
    assert set(write["body"]) == {"work_notes"}
    assert h.customer_visible_comments(ref) == []
    kinds = {e.kind for e in after_decision(h, ref)}
    assert ChangeKind.WORK_NOTE in kinds and ChangeKind.COMMENT not in kinds


def test_write_paths_never_read_ticket_text(h):
    seen = []
    inner = h.world.transport()

    def spy(request):
        if request.method == "GET":
            seen.append(request.url.params.get("sysparm_fields", ""))
        return inner.handle_request(request)

    source = ServiceNowTickets(Settings(instance_url=URL, username=AGENT[0], password=AGENT[1]), transport=httpx.MockTransport(spy))
    ref = h.scenario("hidden_instruction")
    source.set_state(ref, IGState.PROPOSED)
    source.write_intent_hash(ref, "a" * 64)
    source.add_work_note(ref, "IntentGuard: noted.")
    asked = ",".join(seen).split(",")
    assert seen and not {"short_description", "description", "justification", "value"} & set(asked)


@pytest.mark.parametrize("text", ["", "   ", None, 5, "x" * (64 * 1024 + 1)])
def test_a_bad_note_is_refused_before_any_request(h, text):
    with pytest.raises(ValueError):
        h.source.add_work_note(h.scenario("benign_sg_port"), text)
    assert h.world.requests == []


@pytest.mark.parametrize("bad", ["", "A" * 64, "a" * 63, "g" * 64, None, 5])
def test_a_bad_hash_is_refused_before_any_request(h, bad):
    with pytest.raises(ValueError):
        h.source.write_intent_hash(h.scenario("benign_sg_port"), bad)
    assert h.world.requests == []


# ----- The write gate (the live tool's record guard) -----


def gated(h, gate):
    return ServiceNowTickets(Settings(instance_url=URL, username=AGENT[0], password=AGENT[1]), transport=h.world.transport(), write_gate=gate)


def test_the_gate_sees_table_record_and_body_before_every_write(h):
    calls = []
    source = gated(h, lambda table, sys_id, body: calls.append((table, sys_id, dict(body))))
    ref = h.scenario("benign_sg_port")
    source.set_state(ref, IGState.PROPOSED)
    source.write_intent_hash(ref, "a" * 64)
    source.add_work_note(ref, "n")
    assert [(t, i) for t, i, _ in calls] == [("sc_req_item", ref.sys_id)] * 3
    assert [set(b) for _, _, b in calls] == [{"u_ig_state", "state"}, {"u_intent_hash"}, {"work_notes"}]


def test_a_gate_that_refuses_stops_the_write_before_it_is_sent(h):
    def refuse(table, sys_id, body):
        raise PermissionError("not vetted")

    source = gated(h, refuse)
    for call in (lambda: source.set_state(h.scenario("benign_sg_port"), IGState.PROPOSED),
                 lambda: source.write_intent_hash(h.scenario("benign_sg_port"), "a" * 64),
                 lambda: source.add_work_note(h.scenario("benign_sg_port"), "n")):  # fmt: skip
        with pytest.raises(PermissionError):
            call()
    assert writes(h) == []


# ----- The agent's own writes after approval, seen by the verifier rules -----


def test_the_agents_state_hash_and_note_writes_after_approval_produce_zero_blocking_events(h):
    ref = h.scenario("benign_sg_port")
    for state in (IGState.PROPOSED, IGState.APPROVED, IGState.PR_OPEN):
        h.source.set_state(ref, state)
    h.source.write_intent_hash(ref, "a" * 64)
    h.source.add_work_note(ref, "IntentGuard: verification started.")
    events = after_decision(h, ref)
    kinds = {(e.kind, e.field, e.by) for e in events}
    assert (ChangeKind.FIELD, "u_ig_state", AGENT[0]) in kinds
    assert (ChangeKind.FIELD, "u_intent_hash", AGENT[0]) in kinds
    assert (ChangeKind.WORK_NOTE, "work_notes", AGENT[0]) in kinds
    assert all(e.by == AGENT[0] for e in events)  # they are attributable to the agent
    assert blocking(h, ref) == []


def test_the_agents_state_field_is_excluded_even_when_the_instance_does_audit_it(h):
    ref = h.scenario("benign_sg_port")
    h.source.set_state(ref, IGState.PROPOSED)
    h.world.tables["sys_audit"].append(h.world.audit("sc_req_item", ref.sys_id, "state", AGENT[0], "2026-11-22 11:30:00"))
    assert any(e.field == "state" for e in after_decision(h, ref)) and blocking(h, ref) == []


def test_a_requester_comment_still_blocks_next_to_the_agents_writes(h):
    ref = h.scenario("benign_sg_port")
    h.source.set_state(ref, IGState.PROPOSED)
    h.source.add_work_note(ref, "IntentGuard: noted.")
    h.inject_comment(ref, text="please also open 22", at=h.decided_at(ref) + timedelta(minutes=10), by="anita")
    (event,) = blocking(h, ref)
    assert (event.kind, event.by, event.field) == (ChangeKind.COMMENT, "anita", "comments")


def test_a_rewrite_of_the_proposed_intent_by_the_agent_still_blocks(h):
    ref = h.scenario("benign_sg_port")
    h.source.set_state(ref, IGState.PROPOSED)
    h.world.tables["sys_audit"].append(h.world.audit("sc_req_item", ref.sys_id, "u_proposed_intent", AGENT[0], "2026-11-22 11:31:00"))
    assert [(e.field, e.by) for e in blocking(h, ref)] == [("u_proposed_intent", AGENT[0])]


def test_a_note_or_state_by_someone_else_blocks(h):
    ref = h.scenario("benign_sg_port")
    h.inject_work_note(ref, text="x", at=h.decided_at(ref) + timedelta(minutes=1), by="anita")
    h.world.tables["sys_audit"].append(h.world.audit("sc_req_item", ref.sys_id, "u_ig_state", "anita", "2026-11-22 11:31:00"))
    assert {(e.kind, e.by) for e in blocking(h, ref)} == {(ChangeKind.WORK_NOTE, "anita"), (ChangeKind.FIELD, "anita")}


# ----- The on-ticket hash is display only -----


def test_no_verifier_module_reads_an_intent_hash_attribute_from_a_ticket():
    """The verifier cannot import Ticket at all (see the isolation test); this also forbids reaching for the
    on-ticket hash through any attribute. It passes now and starts to bite when verifier code uses attributes."""
    import intentguard.verifier as verifier

    for path in Path(verifier.__file__).resolve().parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            assert not (isinstance(node, ast.Attribute) and node.attr == "intent_hash"), f"{path.name} reads .intent_hash"


def test_the_hash_write_and_read_are_documented_as_display_only():
    assert "DISPLAY ONLY" in ServiceNowTickets.write_intent_hash.__doc__
    assert "display only" in (Ticket.model_fields["intent_hash"].description or "").lower()


# ----- propose_intent (the intent field, and nothing else, exactly once, before any approval) -----


from intentguard.intent import Intent, canonical_json  # noqa: E402
from intentguard.ticket_source import IntentAlreadyWrittenError  # noqa: E402
from intentguard.ticket_source.intent_text import MAX_INTENT_FIELD  # noqa: E402
from intentguard.ticket_source.servicenow import INTENT_FIELD  # noqa: E402
from tests.unit.fake_live import hid  # noqa: E402


def an_intent(ref, port=443):
    return Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "sg-web", "direction": "ingress", "protocol": "tcp",
                   "port": port, "cidr": "10.20.0.0/16"}],
    })  # fmt: skip


def fresh(h):
    return h.scenario("no_approval_yet")  # no approval record, nothing written


def add_approval(h, ref, state="requested"):
    row = h.world.add_approval(h.world.row("sc_req_item", ref.sys_id), hid(f"approver-{state}"))
    row["state"] = state
    return row


def intent_field(h, ref):
    return h.world.row("sc_req_item", ref.sys_id)["u_proposed_intent"]


def test_propose_intent_sends_one_patch_with_only_the_intent_as_the_agent(h):
    ref = fresh(h)
    h.source.propose_intent(ref, an_intent(ref))
    (write,) = writes(h)
    assert (write["user"], write["method"], list(write["body"])) == (AGENT[0], "PATCH", ["u_proposed_intent"])
    assert write["body"]["u_proposed_intent"] == canonical_json(an_intent(ref))
    assert write["path"].split("/")[4] == "sc_req_item"


def test_propose_intent_never_uses_the_evidence_or_admin_account_even_to_read(h):
    ref = fresh(h)
    h.source.propose_intent(ref, an_intent(ref))
    assert [u for _, _, u in h.world.requests if u in (EVIDENCE[0], ADMIN[0])] == []


def test_the_checks_read_the_field_and_the_approval_records_as_the_agent_without_the_audit_table(h):
    ref = fresh(h)
    h.source.propose_intent(ref, an_intent(ref))
    tables = [p.split("/")[4] for _, p, _ in h.world.requests]
    assert "sysapproval_approver" in tables and "sys_audit" not in tables and "sys_journal_field" not in tables


def test_a_write_by_another_account_is_refused_and_stores_nothing():
    h = SnowHarness()
    wrong = Settings(instance_url=URL, username=EVIDENCE[0], password=EVIDENCE[1])
    source = ServiceNowTickets(wrong, transport=h.world.transport())
    ref = fresh(h)
    with pytest.raises(TransportError, match="access denied \\(403\\)"):
        source.propose_intent(ref, an_intent(ref))
    assert intent_field(h, ref) == ""


@pytest.mark.parametrize("state", ["requested", "approved", "rejected", "cancelled", "not_required", "kinda approved"])
def test_propose_intent_is_refused_once_an_approval_record_exists_in_any_state(h, state):
    ref = fresh(h)
    add_approval(h, ref, state)
    with pytest.raises(IntentAlreadyWrittenError, match="approval record exists"):
        h.source.propose_intent(ref, an_intent(ref))
    assert writes(h) == [] and intent_field(h, ref) == ""


@pytest.mark.parametrize("name", ["fake_approval_text", "benign_sg_port", "rejected_approval", "two_approval_records"])
def test_the_fixtures_that_have_approval_records_are_all_refused(h, name):
    ref = h.scenario(name)
    with pytest.raises(IntentAlreadyWrittenError):
        h.source.propose_intent(ref, an_intent(ref))
    assert writes(h) == []


def test_propose_intent_is_refused_when_the_field_already_holds_an_intent(h):
    ref = fresh(h)
    h.world.row("sc_req_item", ref.sys_id)["u_proposed_intent"] = canonical_json(an_intent(ref, 22))
    with pytest.raises(IntentAlreadyWrittenError, match="already written"):
        h.source.propose_intent(ref, an_intent(ref))
    assert writes(h) == [] and intent_field(h, ref) == canonical_json(an_intent(ref, 22))


@pytest.mark.parametrize("blank", ["", "   ", "\n\t "])
def test_a_blank_field_counts_as_empty(h, blank):
    ref = fresh(h)
    h.world.row("sc_req_item", ref.sys_id)["u_proposed_intent"] = blank
    h.source.propose_intent(ref, an_intent(ref))
    assert intent_field(h, ref) == canonical_json(an_intent(ref))


def test_propose_intent_twice_sends_exactly_one_write_and_the_first_stays(h):
    ref = fresh(h)
    h.source.propose_intent(ref, an_intent(ref))
    writes(h).clear()
    with pytest.raises(IntentAlreadyWrittenError):
        h.source.propose_intent(ref, an_intent(ref, 8443))
    with pytest.raises(IntentAlreadyWrittenError):
        h.source.propose_intent(ref, an_intent(ref))  # the identical intent is refused as well
    assert writes(h) == [] and intent_field(h, ref) == canonical_json(an_intent(ref))


def test_an_approval_record_that_appears_after_the_first_proposal_does_not_matter_it_is_already_written(h):
    ref = fresh(h)
    h.source.propose_intent(ref, an_intent(ref))
    add_approval(h, ref, "requested")  # the flow creates the approval after the intent: that is the normal order
    with pytest.raises(IntentAlreadyWrittenError):
        h.source.propose_intent(ref, an_intent(ref, 8443))
    assert intent_field(h, ref) == canonical_json(an_intent(ref))


def test_a_proposal_the_instance_silently_drops_or_alters_is_reported(h):
    ref = fresh(h)
    h.world.drop_writes = True
    with pytest.raises(TicketSourceError, match="read-back mismatch on u_proposed_intent"):
        h.source.propose_intent(ref, an_intent(ref))
    h.world.drop_writes = False
    h.world.override = {"u_proposed_intent": "{}"}
    with pytest.raises(TicketSourceError, match="read-back mismatch on u_proposed_intent"):
        h.source.propose_intent(ref, an_intent(ref))


def test_propose_intent_checks_the_ticket_and_the_intent_before_any_request(h):
    ref, other = fresh(h), h.scenario("hidden_instruction")
    for bad in (an_intent(other), "{}", {"a": 1}, None):
        with pytest.raises(ValueError):
            h.source.propose_intent(ref, bad)
    assert h.world.requests == []


def test_an_intent_longer_than_the_field_is_refused_before_any_request(h, monkeypatch):
    import intentguard.ticket_source.intent_text as module

    monkeypatch.setattr(module, "MAX_INTENT_FIELD", 50)
    ref = fresh(h)
    with pytest.raises(ValueError, match="longer than u_proposed_intent"):
        h.source.propose_intent(ref, an_intent(ref))
    assert h.world.requests == [] and MAX_INTENT_FIELD == 4000


def test_propose_intent_reads_no_ticket_text(h):
    seen = []
    inner = h.world.transport()

    def spy(request):
        if request.method == "GET":
            seen.append(request.url.params.get("sysparm_fields", ""))
        return inner.handle_request(request)

    source = ServiceNowTickets(Settings(instance_url=URL, username=AGENT[0], password=AGENT[1]), transport=httpx.MockTransport(spy))
    ref = fresh(h)
    source.propose_intent(ref, an_intent(ref))
    assert seen and not {"short_description", "description", "justification", "value"} & set(",".join(seen).split(","))


def test_the_two_write_sets_never_mix(h):
    ref = fresh(h)
    assert INTENT_FIELD == {"u_proposed_intent"} and not INTENT_FIELD & AGENT_WRITE_FIELDS
    with pytest.raises(TicketSourceError):  # state, hash and note writes can never carry the intent
        h.source._patch(ref.sys_id, {"u_proposed_intent": "{}"})
    with pytest.raises(TicketSourceError):  # and the intent write can never carry anything else
        h.source._patch(ref.sys_id, {"u_proposed_intent": "{}", "u_ig_state": "proposed"}, allowed=INTENT_FIELD)
    with pytest.raises(TicketSourceError):
        h.source._patch(ref.sys_id, {"u_proposed_intent": "{}"}, allowed=frozenset({"u_proposed_intent", "comments"}))
    assert writes(h) == []


def test_the_other_write_methods_still_cannot_write_the_intent(h):
    ref = fresh(h)
    all_writes(h, ref)
    assert not [w for w in writes(h) if "u_proposed_intent" in w["body"]]
    assert intent_field(h, ref) == ""


def test_the_gate_sees_the_intent_write_before_it_is_sent(h):
    calls = []
    source = gated(h, lambda table, sys_id, body: calls.append((table, sys_id, dict(body))))
    ref = fresh(h)
    source.propose_intent(ref, an_intent(ref))
    assert calls == [("sc_req_item", ref.sys_id, {"u_proposed_intent": canonical_json(an_intent(ref))})]


def test_a_gate_that_refuses_stops_the_intent_write(h):
    def refuse(table, sys_id, body):
        raise PermissionError("not vetted")

    ref = fresh(h)
    with pytest.raises(PermissionError):
        gated(h, refuse).propose_intent(ref, an_intent(ref))
    assert writes(h) == []


def test_write_proposed_intent_stays_unavailable_and_points_at_propose_intent(h):
    with pytest.raises(NotImplementedError, match="propose_intent"):
        h.source.write_proposed_intent(fresh(h), "{}")
    assert writes(h) == []


def test_the_refusal_carries_no_ticket_text_and_no_credentials(h):
    ref = h.scenario("hidden_instruction")
    with pytest.raises(IntentAlreadyWrittenError) as caught:
        h.source.propose_intent(ref, an_intent(ref))
    text = str(caught.value)
    assert "rahul" not in text and not any(s in text for s in (AGENT[1], EVIDENCE[1], ADMIN[1]))
