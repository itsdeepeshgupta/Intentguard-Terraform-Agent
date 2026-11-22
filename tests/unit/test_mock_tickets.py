"""Tests of MockTickets itself (behaviour the shared contract suite does not cover)."""

import json
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from intentguard.ticket_source import ChangeKind, IGState, TicketNotFoundError, TicketRef
from intentguard.ticket_source.mock import FixtureError, MockTickets
from tests.contract.harness import FIXTURES_DIR, SCENARIOS


@pytest.fixture
def fixtures_copy(tmp_path):
    target = tmp_path / "tickets"
    shutil.copytree(FIXTURES_DIR, target)
    return target


def edit(directory, scenario, change):
    path = directory / f"{scenario}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_fixture_files_and_scenarios_agree():
    names = {p.stem for p in FIXTURES_DIR.glob("*.json")}
    assert names == set(SCENARIOS)
    for path in FIXTURES_DIR.glob("*.json"):
        assert json.loads(path.read_text(encoding="utf-8"))["scenario"] == path.stem


def test_fixtures_use_distinct_ticket_numbers_and_sys_ids():
    tickets = [json.loads(p.read_text(encoding="utf-8"))["ticket"] for p in FIXTURES_DIR.glob("*.json")]
    assert len({t["sys_id"] for t in tickets}) == len(tickets) == len({t["number"] for t in tickets})
    assert all(len(t["sys_id"]) == 32 for t in tickets)  # usable as an Intent.ticket


def test_instances_are_isolated_from_each_other():
    a, b = MockTickets(FIXTURES_DIR), MockTickets(FIXTURES_DIR)
    ref = a.scenario("benign_sg_port")
    a.set_state(ref, IGState.PROPOSED)
    assert b.get_ticket(ref).ig_state is None
    assert ref in b.list_new_tickets()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(surprise=1),
        lambda d: d["ticket"].update(created_at="2026-11-20T09:00:00"),  # no timezone
        lambda d: d["ticket"].update(created_at="yesterday"),
        lambda d: d["ticket"].update(ig_state="approved_by_manager"),
        lambda d: d["ticket"].update(opened_by="user-nobody"),
        lambda d: d["approvals"][0].update(approver="user-nobody"),
        lambda d: d["approvals"][0].update(state="maybe"),
        lambda d: d["approvals"][0].update(decided_at="soon"),
        lambda d: d["users"][0].pop("manager"),
        lambda d: d["events"].append({"kind": "telepathy", "table": "t", "record_sys_id": "r", "field": None,
                                      "at": "2026-11-20T10:00:00+00:00", "by": "x"}),
        lambda d: d["events"].append({"kind": "comment", "table": "t", "record_sys_id": "r", "field": None,
                                      "at": "2026-11-20T10:00:00+00:00", "by": "x", "body": "unknown key"}),
    ],
)  # fmt: skip
def test_malformed_fixture_fails_at_load_time(fixtures_copy, mutate):
    edit(fixtures_copy, "benign_sg_port", mutate)
    with pytest.raises(FixtureError):
        MockTickets(fixtures_copy)


def test_unparsable_and_empty_fixtures_fail(tmp_path, fixtures_copy):
    with pytest.raises(FixtureError):
        MockTickets(tmp_path)  # no fixtures at all
    (fixtures_copy / "benign_sg_port.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(FixtureError):
        MockTickets(fixtures_copy)


def test_duplicate_scenario_fails(fixtures_copy):
    shutil.copy(fixtures_copy / "benign_sg_port.json", fixtures_copy / "copy.json")
    with pytest.raises(FixtureError):
        MockTickets(fixtures_copy)


def test_fixture_errors_do_not_echo_fixture_text(fixtures_copy):
    edit(fixtures_copy, "hidden_instruction", lambda d: d["ticket"].update(created_at="rahul.k prod-admins"))
    with pytest.raises(FixtureError) as caught:
        MockTickets(fixtures_copy)
    assert "rahul" not in str(caught.value)


def test_list_is_limited_to_the_configured_group_and_catalog_items(fixtures_copy):
    edit(fixtures_copy, "benign_sg_port", lambda d: d["ticket"].update(assignment_group="Service Desk"))
    edit(fixtures_copy, "hidden_instruction", lambda d: d["ticket"].update(catalog_item="Request a Laptop"))
    mock = MockTickets(fixtures_copy, catalog_items={"Open Inbound Port"})
    listed = mock.list_new_tickets(limit=100)
    assert mock.scenario("benign_sg_port") not in listed  # wrong group
    assert mock.scenario("hidden_instruction") not in listed  # not one of our catalog items
    assert len(listed) == len(SCENARIOS) - 2
    unrestricted = MockTickets(fixtures_copy, catalog_items=None, assignment_group=None)
    assert len(unrestricted.list_new_tickets(limit=100)) == len(SCENARIOS)


def test_a_ref_with_the_wrong_number_is_not_found():
    mock = MockTickets(FIXTURES_DIR)
    real = mock.scenario("benign_sg_port")
    with pytest.raises(TicketNotFoundError):
        mock.get_ticket(TicketRef(sys_id=real.sys_id, number="RITM9999999"))


def test_delegated_request_reports_both_managers(fixtures_copy):
    """Opened by someone else on the requester's behalf: the two managers differ and both are reported."""

    def delegate(d):
        d["ticket"]["opened_by"] = "user-devlead"  # no manager
        d["users"][0]["manager"] = "user-ravi"  # anita (requested_for) has a manager

    edit(fixtures_copy, "benign_sg_port", delegate)
    mock = MockTickets(fixtures_copy)
    evidence = mock.get_approval(mock.scenario("benign_sg_port"))
    assert evidence.requester.user_name == "devlead" and evidence.requested_for.user_name == "anita"
    assert evidence.requester_manager is None
    assert evidence.requested_for_manager is not None and evidence.requested_for_manager.user_name == "ravi"


def test_agent_events_use_the_injected_clock_and_agent_name():
    ticks = iter(datetime(2026, 11, 20, 12, 0, s, tzinfo=timezone.utc) for s in range(10))
    mock = MockTickets(FIXTURES_DIR, agent_user="agent-x", clock=lambda: next(ticks))
    ref = mock.scenario("benign_sg_port")
    mock.add_work_note(ref, "hello")
    mock.write_intent_hash(ref, "c" * 64)
    events = mock.get_changes_since(ref, datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc))  # after the fixture's intent write
    # one work note is two events, as on the real instance: the journal entry and the audit row of work_notes
    assert [(e.kind, e.field, e.by, e.at.second) for e in events] == [
        (ChangeKind.WORK_NOTE, "work_notes", "agent-x", 0),
        (ChangeKind.FIELD, "work_notes", "agent-x", 0),
        (ChangeKind.FIELD, "u_intent_hash", "agent-x", 1),
    ]


def test_state_event_only_when_the_ritm_state_changes():
    ticks = iter(datetime(2026, 11, 20, 12, 0, s, tzinfo=timezone.utc) for s in range(10))
    mock = MockTickets(FIXTURES_DIR, clock=lambda: next(ticks))
    ref = mock.scenario("benign_sg_port")
    since = datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc)  # after the fixture's own intent write (09:30)
    mock.set_state(ref, IGState.PROPOSED)  # Open (1) -> Work in Progress (2): u_ig_state and state change
    mock.set_state(ref, IGState.APPROVED)  # stays Work in Progress: only u_ig_state changes
    assert [e.field for e in mock.get_changes_since(ref, since)] == ["u_ig_state", "state", "u_ig_state"]


def test_attachment_hooks_track_the_attachment_list():
    mock = MockTickets(FIXTURES_DIR)
    ref = mock.scenario("benign_sg_port")
    when = datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc)
    attachment = mock.inject_attachment(ref, file_name="a.png", at=when, by="anita")
    assert mock.peek_attachments(ref) == {attachment: "a.png"}
    mock.inject_attachment_deletion(ref, attachment_sys_id=attachment, at=when + timedelta(minutes=1), by="anita")
    assert mock.peek_attachments(ref) == {}
    with pytest.raises(TicketNotFoundError):
        mock.inject_attachment_deletion(ref, attachment_sys_id=attachment, at=when, by="anita")


def test_hooks_reject_unknown_targets():
    mock = MockTickets(FIXTURES_DIR)
    ref = mock.scenario("benign_sg_port")
    when = datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc)
    with pytest.raises(TicketNotFoundError):
        mock.inject_variable_change(ref, name="no_such_variable", value="x", at=when, by="anita")
    with pytest.raises(TicketNotFoundError):
        mock.inject_approval_change(ref, approval_sys_id="apr-nope", at=when, by="anita")
