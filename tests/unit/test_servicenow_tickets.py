"""ServiceNowTickets read paths against the in-memory fake. What the shared contract suite does not cover:
which account reads what, fail-closed behaviour, paging, query safety, fallbacks and hostile data."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from intentguard.config import Settings
from intentguard.ticket_source import ApprovalState, ChangeKind, IGState, TicketNotFoundError, TicketRef
from intentguard.ticket_source.errors import TicketSourceError, TransportError
from intentguard.ticket_source.servicenow import PAGE_SIZE, ServiceNowTickets
from tests.contract.snow_world import URL, SnowHarness, fmt, settings, sid
from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE

LATER = timedelta(minutes=10)
EVIDENCE_TABLES = {"sys_journal_field", "sys_attachment", "sys_audit", "sys_audit_delete"}


@pytest.fixture
def h():
    return SnowHarness()


def changes(h, name="benign_sg_port", since=None):
    ref = h.scenario(name)
    return h.source.get_changes_since(ref, since or h.decided_at(ref))


def table_of(path: str) -> str:
    return path.split("/")[4]


# ----- Accounts and requests -----


def test_evidence_tables_are_read_with_the_evidence_account_and_the_rest_with_the_agent(h):
    ref = h.scenario("benign_sg_port")
    h.source.get_ticket(ref)
    h.source.get_approval(ref)
    h.source.get_changes_since(ref, h.decided_at(ref))
    h.source.list_new_tickets()
    by_table: dict[str, set[str]] = {}
    for _, path, user in h.world.requests:
        by_table.setdefault(table_of(path), set()).add(user)
    for table, users in by_table.items():
        assert users == ({EVIDENCE[0]} if table in EVIDENCE_TABLES else {AGENT[0]}), table
    assert EVIDENCE_TABLES <= set(by_table)


def test_only_get_requests_on_the_table_api_are_sent(h):
    ref = h.scenario("benign_sg_port")
    h.source.get_ticket(ref)
    h.source.get_approval(ref)
    h.source.get_changes_since(ref, datetime(2026, 1, 1, tzinfo=timezone.utc))
    h.source.list_new_tickets()
    assert {m for m, _, _ in h.world.requests} == {"GET"}
    assert all(p.startswith("/api/now/table/") for _, p, _ in h.world.requests)


def test_the_admin_account_is_never_used(h):
    ref = h.scenario("benign_sg_port")
    h.source.get_ticket(ref)
    h.source.get_changes_since(ref, h.decided_at(ref))
    assert ADMIN[0] not in {u for _, _, u in h.world.requests}


def test_session_cookies_never_make_one_account_act_as_the_other(h):
    """The fake lets a session cookie win over Basic credentials, like the real instance does."""
    ref = h.scenario("benign_sg_port")
    h.source.get_changes_since(ref, h.decided_at(ref))  # interleaves agent and evidence calls
    users = [u for _, _, u in h.world.requests]
    assert AGENT[0] in users and EVIDENCE[0] in users
    assert all(u == (EVIDENCE[0] if table_of(p) in EVIDENCE_TABLES else AGENT[0]) for _, p, u in h.world.requests)


def test_without_an_evidence_account_reading_changes_is_an_error_not_an_empty_list():
    h = SnowHarness(evidence=None)  # falls back to the agent, which gets 404 on the evidence tables
    ref = h.scenario("benign_sg_port")
    with pytest.raises(TransportError, match="evidence account.*sys_journal_field.*404"):
        h.source.get_changes_since(ref, datetime(2026, 1, 1, tzinfo=timezone.utc))


def test_a_wrong_evidence_password_is_an_error_naming_the_account():
    h = SnowHarness()
    h.world.users[EVIDENCE[0]] = "rotated"
    with pytest.raises(TransportError, match="evidence account.*401"):
        h.source.get_changes_since(h.scenario("benign_sg_port"), datetime(2026, 1, 1, tzinfo=timezone.utc))


def test_errors_never_contain_credentials(h):
    h.world.users[EVIDENCE[0]] = "rotated"
    with pytest.raises(TransportError) as caught:
        h.source.get_changes_since(h.scenario("benign_sg_port"), datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert not any(s in str(caught.value) + repr(caught.value) for s in (AGENT[1], EVIDENCE[1], ADMIN[1], "rotated"))


def test_unreachable_instance_and_hibernation_are_transport_errors():
    def boom(request):
        raise httpx.ConnectError("no route")

    source = ServiceNowTickets(settings(), transport=httpx.MockTransport(boom))
    with pytest.raises(TransportError, match="ConnectError"):
        source.list_new_tickets()
    h = SnowHarness()
    h.world.hibernating = True
    with pytest.raises(TransportError, match="hibernating"):
        h.source.get_ticket(h.scenario("benign_sg_port"))


def test_write_methods_are_not_implemented_yet(h):
    ref = h.scenario("benign_sg_port")
    for call in (lambda: h.source.write_proposed_intent(ref, "{}"), lambda: h.source.write_intent_hash(ref, "a" * 64),
                 lambda: h.source.add_work_note(ref, "x"), lambda: h.source.set_state(ref, IGState.PROPOSED)):  # fmt: skip
        with pytest.raises(NotImplementedError):
            call()
    assert {m for m, _, _ in h.world.requests} <= {"GET"}  # nothing was sent


# ----- list_new_tickets -----


def test_list_new_tickets_filters_by_catalog_item_group_active_and_state(h):
    wanted = h.world.row("sc_req_item", h.scenario("benign_sg_port").sys_id)
    other_item = dict(wanted, sys_id=sid("x1"), number="RITM9000001", cat_item=sid("another item"))
    other_group = dict(wanted, sys_id=sid("x2"), number="RITM9000002", assignment_group=sid("another group"))
    closed = dict(wanted, sys_id=sid("x3"), number="RITM9000003", active="false")
    taken = dict(wanted, sys_id=sid("x4"), number="RITM9000004", u_ig_state="proposed")
    h.world.tables["sc_req_item"] += [other_item, other_group, closed, taken]
    h.world.tables["sc_cat_item"].append({"sys_id": sid("another item"), "name": "Something Else", "active": "true"})
    refs = {r.number for r in h.source.list_new_tickets(limit=100)}
    assert wanted["number"] in refs
    assert refs.isdisjoint({"RITM9000001", "RITM9000002", "RITM9000003", "RITM9000004"})


def test_list_new_tickets_is_oldest_first_and_limited(h):
    refs = h.source.list_new_tickets(limit=100)
    created = [h.world.row("sc_req_item", r.sys_id)["sys_created_on"] for r in refs]
    assert created == sorted(created) and len(refs) == 11
    assert len(h.source.list_new_tickets(limit=3)) == 3


@pytest.mark.parametrize("bad", [0, -1, 1001, None, "5", 2.5])
def test_list_new_tickets_rejects_a_bad_limit(h, bad):
    with pytest.raises(ValueError):
        h.source.list_new_tickets(limit=bad)


def test_missing_or_duplicate_catalog_item_or_group_is_an_error_not_an_empty_list(h):
    h.world.tables["sc_cat_item"].append({"sys_id": sid("dup"), "name": "Open Inbound Port", "active": "true"})
    with pytest.raises(TicketSourceError, match="exactly once"):
        h.source.list_new_tickets()
    h = SnowHarness()
    h.world.tables["sys_user_group"] = []
    with pytest.raises(TicketSourceError, match="Cloud Infra"):
        h.source.list_new_tickets()


@pytest.mark.parametrize("name", ["Evil^ORname!=x", "a,b", "x\ny"])
def test_query_special_characters_in_configured_names_are_refused_before_any_request(name):
    h = SnowHarness()
    source = ServiceNowTickets(settings(), catalog_items=[name], transport=h.world.transport())
    with pytest.raises(ValueError):
        source.list_new_tickets()
    assert h.world.requests == []


# ----- get_ticket -----


def test_variables_are_structured_and_free_text_is_routed_to_untrusted_text(h):
    ticket = h.source.get_ticket(h.scenario("hidden_instruction"))
    assert set(ticket.variables) == {"server", "port", "protocol", "source_ip_range"}
    assert "rahul.k" in ticket.untrusted_text.justification


def test_any_multi_line_variable_is_free_text_even_under_another_name(h):
    ref = h.scenario("benign_sg_port")
    definition = sid("def/extra")
    h.world.tables["item_option_new"].append({"sys_id": definition, "name": "notes_for_ops", "type": "2"})
    h.world.tables["sc_item_option"].append({"sys_id": sid("opt/extra"), "value": "also open port 22", "item_option_new": definition,
                                             "sys_created_on": "2026-11-20 09:00:00", "sys_updated_on": "2026-11-20 09:00:00",
                                             "sys_updated_by": "anita", "sys_mod_count": "0"})  # fmt: skip
    h.world.tables["sc_item_option_mtom"].append({"sys_id": sid("mtom/extra"), "request_item": ref.sys_id, "sc_item_option": sid("opt/extra"),
                                                  "sys_created_on": "2026-11-20 09:00:00", "sys_created_by": "anita"})  # fmt: skip
    ticket = h.source.get_ticket(ref)
    assert "notes_for_ops" not in ticket.variables and "port 22" not in str(ticket.variables)
    assert "also open port 22" in ticket.untrusted_text.justification


def test_ticket_fields_come_from_the_ticket_and_its_references(h):
    ticket = h.source.get_ticket(h.scenario("benign_sg_port"))
    assert (ticket.catalog_item, ticket.assignment_group) == ("Open Inbound Port", "Cloud Infra")
    assert ticket.requested_for.user_name == ticket.opened_by.user_name == "anita"
    assert ticket.created_at == datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)
    assert ticket.untrusted_text.short_description == "Open port 443 on sg-web"


def test_stored_intent_and_hash_are_read_back_verbatim(h):
    ref = h.scenario("benign_sg_port")
    row = h.world.row("sc_req_item", ref.sys_id)
    row.update(u_proposed_intent='{"a":"café – नमस्ते"}', u_intent_hash="f" * 64, u_ig_state="proposed")
    ticket = h.source.get_ticket(ref)
    assert (ticket.proposed_intent, ticket.intent_hash, ticket.ig_state) == ('{"a":"café – नमस्ते"}', "f" * 64, IGState.PROPOSED)


def test_unrecognised_ig_state_fails_closed(h):
    ref = h.scenario("benign_sg_port")
    h.world.row("sc_req_item", ref.sys_id)["u_ig_state"] = "test"  # a stray value, as seen on the PDI
    with pytest.raises(TicketSourceError, match="u_ig_state"):
        h.source.get_ticket(ref)


def test_a_variable_that_appears_twice_fails_closed(h):
    ref = h.scenario("benign_sg_port")
    link = next(m for m in h.world.tables["sc_item_option_mtom"] if m["request_item"] == ref.sys_id)
    option = h.world.row("sc_item_option", link["sc_item_option"])
    h.world.tables["sc_item_option"].append(dict(option, sys_id=sid("dup-option")))  # a second value, same variable
    h.world.tables["sc_item_option_mtom"].append(dict(link, sys_id=sid("dup-link"), sc_item_option=sid("dup-option")))
    with pytest.raises(TicketSourceError, match="twice"):
        h.source.get_ticket(ref)


def test_ticket_without_requested_for_fails_closed(h):
    ref = h.scenario("benign_sg_port")
    h.world.row("sc_req_item", ref.sys_id)["requested_for"] = ""
    with pytest.raises(TicketSourceError, match="requested_for"):
        h.source.get_ticket(ref)


@pytest.mark.parametrize("ref", [
    TicketRef(sys_id="not-a-sys-id", number="RITM1"),
    TicketRef(sys_id="x^ORsys_idISNOTEMPTY", number="RITM1"),
    TicketRef(sys_id="0" * 32, number="RITM1"),
])  # fmt: skip
def test_malformed_or_unknown_refs_are_not_found_and_send_no_query_for_garbage(h, ref):
    with pytest.raises(TicketNotFoundError):
        h.source.get_ticket(ref)
    assert not any("ORsys_id" in str(p) for _, p, _ in h.world.requests)


def test_ref_with_the_wrong_number_is_not_found(h):
    real = h.scenario("benign_sg_port")
    with pytest.raises(TicketNotFoundError):
        h.source.get_ticket(TicketRef(sys_id=real.sys_id, number="RITM0000001"))


# ----- get_approval -----


def test_decision_time_and_decider_come_from_the_audit_row(h):
    ref = h.scenario("benign_sg_port")
    (record,) = h.source.get_approval(ref).approvals
    assert (record.decided_at, record.decided_by) == (datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc), "ravi")


def test_the_row_update_time_is_not_used_as_decision_time(h):
    ref = h.scenario("benign_sg_port")
    h.world.row("sysapproval_approver", sid("apr-01-1"))["sys_updated_on"] = "2030-01-01 00:00:00"
    (record,) = h.source.get_approval(ref).approvals
    assert record.decided_at == datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)


def test_the_latest_change_into_the_current_state_is_the_decision(h):
    ref = h.scenario("benign_sg_port")
    t0 = h.decided_at(ref)
    h.inject_approval_change(ref, approval_sys_id="apr-01-1", at=t0 + timedelta(hours=1), by="ravi", new_state=ApprovalState.REJECTED)
    h.inject_approval_change(ref, approval_sys_id="apr-01-1", at=t0 + timedelta(hours=2), by="priya", new_state=ApprovalState.APPROVED)
    (record,) = h.source.get_approval(ref).approvals
    assert (record.state, record.decided_at, record.decided_by) == (ApprovalState.APPROVED, t0 + timedelta(hours=2), "priya")


def test_a_decided_record_with_no_audit_row_has_no_decision_time(h):
    ref = h.scenario("benign_sg_port")
    h.world.tables["sys_audit"] = [r for r in h.world.tables["sys_audit"] if r["tablename"] != "sysapproval_approver"]
    (record,) = h.source.get_approval(ref).approvals
    assert record.state is ApprovalState.APPROVED and record.decided_at is None and record.decided_by is None


def test_unrecognised_approval_state_fails_closed(h):
    ref = h.scenario("benign_sg_port")
    h.world.row("sysapproval_approver", sid("apr-01-1"))["state"] = "kinda approved"
    with pytest.raises(TicketSourceError, match="unrecognised state"):
        h.source.get_approval(ref)


def test_approvals_on_other_tickets_are_not_returned(h):
    assert len(h.source.get_approval(h.scenario("two_approval_records")).approvals) == 2
    assert len(h.source.get_approval(h.scenario("benign_sg_port")).approvals) == 1


def test_manager_is_resolved_for_both_requester_and_requested_for(h):
    evidence = h.source.get_approval(h.scenario("benign_sg_port"))
    assert evidence.requester_manager.user_name == evidence.requested_for_manager.user_name == "ravi"


def test_inactive_manager_is_reported_as_inactive_not_hidden(h):
    ref = h.scenario("benign_sg_port")
    manager = next(u for u in h.world.tables["sys_user"] if u["user_name"] == "ravi" and u["sys_id"] == sid("benign_sg_port/user-ravi"))
    manager["active"] = "false"
    assert h.source.get_approval(ref).requested_for_manager.active is False


# ----- get_changes_since -----


def test_a_clean_ticket_has_no_changes_and_the_decision_itself_is_not_one(h):
    assert changes(h) == []


def test_events_of_other_tickets_do_not_leak_in(h):
    assert changes(h, "post_approval_comment", since=datetime(2026, 1, 1, tzinfo=timezone.utc)) != []
    for e in changes(h, "benign_sg_port", since=datetime(2026, 1, 1, tzinfo=timezone.utc)):
        assert e.by != "someone"


def test_a_variable_edit_without_an_audit_row_is_still_caught_by_the_row_itself(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    h.inject_variable_change(ref, name="port", value="22", at=at, by="anita")
    h.world.tables["sys_audit"] = [r for r in h.world.tables["sys_audit"] if r["tablename"] != "sc_item_option"]
    found = [e for e in changes(h) if e.kind is ChangeKind.VARIABLE]
    assert [(e.field, e.by, e.at) for e in found] == [("port", "anita", at)]


def test_variable_event_names_the_variable_and_has_no_value(h):
    ref = h.scenario("benign_sg_port")
    h.inject_variable_change(ref, name="port", value="22-SECRET-VALUE", at=h.decided_at(ref) + LATER, by="anita")
    events = changes(h)
    assert "SECRET-VALUE" not in repr(events) + "".join(e.model_dump_json() for e in events)
    assert [e.field for e in events if e.kind is ChangeKind.VARIABLE] == ["port"]


def test_a_variable_attached_after_approval_is_caught(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    definition = sid("def/late")
    h.world.tables["item_option_new"].append({"sys_id": definition, "name": "late_var", "type": "6"})
    h.world.tables["sc_item_option"].append({"sys_id": sid("opt/late"), "value": "1", "item_option_new": definition,
                                             "sys_created_on": fmt(at), "sys_updated_on": fmt(at), "sys_updated_by": "anita", "sys_mod_count": "0"})  # fmt: skip
    h.world.tables["sc_item_option_mtom"].append({"sys_id": sid("mtom/late"), "request_item": ref.sys_id, "sc_item_option": sid("opt/late"),
                                                  "sys_created_on": fmt(at), "sys_created_by": "anita"})  # fmt: skip
    assert [(e.field, e.by) for e in changes(h) if e.kind is ChangeKind.VARIABLE] == [("late_var", "anita")]


def test_an_approval_record_added_after_approval_is_caught(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    h.world.tables["sysapproval_approver"].append({"sys_id": sid("late-apr"), "sysapproval": ref.sys_id, "approver": sid("benign_sg_port/user-priya"),
                                                   "state": "requested", "sys_created_on": fmt(at), "sys_created_by": "anita",
                                                   "sys_updated_on": fmt(at), "sys_updated_by": "anita", "sys_mod_count": "0"})  # fmt: skip
    assert [(e.kind, e.by) for e in changes(h)] == [(ChangeKind.APPROVAL, "anita")]


def test_a_later_edit_of_the_approval_record_is_caught_but_not_the_decision(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    h.inject_approval_change(ref, approval_sys_id="apr-01-1", at=at, by="admin", field_name="comments")
    assert [(e.kind, e.field, e.by) for e in changes(h)] == [(ChangeKind.APPROVAL, "comments", "admin")]


def test_attachment_deletion_is_matched_to_the_ticket_by_the_stored_record_only(h):
    ref, other = h.scenario("benign_sg_port"), h.scenario("hidden_instruction")
    at = h.decided_at(ref) + LATER
    mine = h.inject_attachment(ref, file_name="a.png", at=at, by="anita")
    theirs = h.inject_attachment(other, file_name="b.png", at=at, by="anita")
    h.inject_attachment_deletion(ref, attachment_sys_id=mine, at=at + timedelta(minutes=1), by="anita")
    h.inject_attachment_deletion(other, attachment_sys_id=theirs, at=at + timedelta(minutes=1), by="anita")
    deleted = [e for e in changes(h) if e.kind is ChangeKind.ATTACHMENT_DELETED]
    assert [e.record_sys_id for e in deleted] == [mine]


def test_a_deletion_record_with_an_unreadable_payload_is_ignored_not_guessed(h):
    ref = h.scenario("benign_sg_port")
    row = h.world.deletion(sid("zzz"), ref.sys_id, "anita", fmt(h.decided_at(ref) + LATER))
    row["payload"] = "<<<not xml>>>"
    h.world.tables["sys_audit_delete"].append(row)
    assert [e for e in changes(h) if e.kind is ChangeKind.ATTACHMENT_DELETED] == []


def test_file_names_in_attachment_records_never_come_back(h):
    ref = h.scenario("benign_sg_port")
    att = h.inject_attachment(ref, file_name="secret-name.png", at=h.decided_at(ref) + LATER, by="anita")
    h.inject_attachment_deletion(ref, attachment_sys_id=att, at=h.decided_at(ref) + 2 * LATER, by="anita")
    assert "secret-name" not in repr(changes(h))


def test_fields_requested_from_evidence_tables_exclude_bodies_and_values():
    seen = []
    h = SnowHarness()
    inner = h.world.transport()

    def spy(request):
        seen.append((request.url.path.split("/")[-1], request.url.params.get("sysparm_fields", "")))
        return inner.handle_request(request)

    source = ServiceNowTickets(settings(), transport=httpx.MockTransport(spy))
    source.get_changes_since(h.scenario("benign_sg_port"), datetime(2026, 1, 1, tzinfo=timezone.utc))
    evidence_fields = {t: f for t, f in seen if t in EVIDENCE_TABLES}
    assert set(evidence_fields) == EVIDENCE_TABLES
    for table, fields in evidence_fields.items():
        parts = set(fields.split(","))
        assert not parts & {"value", "newvalue", "oldvalue", "file_name", "data"}, table
    assert "payload" in evidence_fields["sys_audit_delete"]  # read only to find table_sys_id, never returned


def test_events_are_compared_at_one_second_resolution_with_a_wide_server_filter(h):
    ref = h.scenario("benign_sg_port")
    decided = h.decided_at(ref)
    h.inject_comment(ref, text="x", at=decided - timedelta(hours=20), by="anita")  # inside the server margin, before since
    h.inject_comment(ref, text="x", at=decided, by="anita")  # the same second
    h.inject_comment(ref, text="x", at=decided - timedelta(seconds=1), by="anita")  # just before
    assert [e.at for e in changes(h) if e.kind is ChangeKind.COMMENT] == [decided]


def test_old_events_far_outside_the_margin_are_not_even_requested(h):
    ref = h.scenario("benign_sg_port")
    h.inject_comment(ref, text="x", at=datetime(2020, 1, 1, tzinfo=timezone.utc), by="anita")
    assert changes(h) == []


def test_work_notes_comments_and_other_journal_elements_are_all_reported(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    h.inject_work_note(ref, text="x", at=at, by="anita")
    h.world.tables["sys_journal_field"].append(h.world.journal(ref.sys_id, "approval_history", "system", fmt(at), "x"))
    kinds = {(e.kind, e.field) for e in changes(h)}
    assert (ChangeKind.WORK_NOTE, "work_notes") in kinds and (ChangeKind.FIELD, "approval_history") in kinds


def test_parent_request_audit_rows_are_included(h):
    ref = h.scenario("benign_sg_port")
    parent = h.world.row("sc_req_item", ref.sys_id)["request"]
    h.world.tables["sys_audit"].append(h.world.audit("sc_request", parent, "short_description", "anita", fmt(h.decided_at(ref) + LATER)))
    events = changes(h)
    assert [(e.table, e.record_sys_id, e.field) for e in events] == [("sc_request", parent, "short_description")]


# ----- Paging -----


def test_more_rows_than_one_page_are_all_returned(h):
    ref = h.scenario("benign_sg_port")
    at = h.decided_at(ref) + LATER
    for i in range(PAGE_SIZE * 2 + 50):
        h.inject_comment(ref, text="x", at=at + timedelta(seconds=i), by="anita")
    assert len([e for e in changes(h) if e.kind is ChangeKind.COMMENT]) == PAGE_SIZE * 2 + 50


def test_a_ticket_with_too_many_rows_is_an_error_not_a_silent_cut_off(h, monkeypatch):
    import intentguard.ticket_source.servicenow as module

    monkeypatch.setattr(module, "MAX_PAGES", 2)
    monkeypatch.setattr(module, "PAGE_SIZE", 10)
    ref = h.scenario("benign_sg_port")
    for i in range(25):
        h.inject_comment(ref, text="x", at=h.decided_at(ref) + timedelta(seconds=i + 1), by="anita")
    with pytest.raises(TicketSourceError, match="too many rows"):
        h.source.get_changes_since(ref, h.decided_at(ref))


def test_since_must_be_timezone_aware(h):
    with pytest.raises(ValueError):
        h.source.get_changes_since(h.scenario("benign_sg_port"), datetime(2026, 1, 1))


def test_malformed_timestamps_from_the_instance_fail_closed(h):
    ref = h.scenario("benign_sg_port")
    h.world.tables["sys_journal_field"].append(h.world.journal(ref.sys_id, "comments", "anita", "yesterday", "x"))
    with pytest.raises(TicketSourceError, match="timestamp"):
        changes(h)
