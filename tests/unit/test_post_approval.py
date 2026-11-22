"""The post-approval allow-list. It is data, and these tests pin exactly what it ignores and what it never does."""

import itertools
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from intentguard.ticket_source import ApprovalEvidence, ApprovalRecord, ApprovalState, ChangeEvent, ChangeKind, TicketRef, UserRef
from intentguard.verifier import post_approval as pa
from intentguard.verifier.post_approval import (
    POST_APPROVAL_ALLOWLIST,
    ActorKind,
    AllowedBookkeeping,
    approver_of_record,
    blocking_events,
    is_agent_owned,
    is_ignorable,
)

DECIDED = datetime(2026, 11, 22, 8, 30, 59, tzinfo=timezone.utc)
APPROVER, REQUESTER, AGENT, ADMIN = "ravi.sharma", "anita.verma", "intentguard.agent", "admin"

# The five triples, written out here on purpose, independently of the module.
FIVE = {
    ("sysapproval_approver", "approval_source", "approver"),
    ("sc_req_item", "approval", "approver"),
    ("sc_req_item", "approval", "system"),
    ("sc_req_item", "approval_history", "system"),
    ("sc_req_item", "approval_set", "system"),
}
ACTORS = {"approver": APPROVER, "system": "system", "requester": REQUESTER, "agent": AGENT, "admin": ADMIN}


def event(table, field, by, *, kind=None, at=DECIDED + timedelta(seconds=1)):
    if kind is None:
        kind = ChangeKind.APPROVAL if table == "sysapproval_approver" else ChangeKind.FIELD
    return ChangeEvent(kind=kind, table=table, record_sys_id="a" * 32, field=field, at=at, by=by)


def ignorable(e, approver=APPROVER, decided=DECIDED):
    return is_ignorable(e, decided_at=decided, approver_user_name=approver)


# ----- The list itself -----


def test_the_list_has_exactly_the_five_entries():
    assert len(POST_APPROVAL_ALLOWLIST) == 5
    assert {(a.table, a.field, "approver" if a.actor is ActorKind.APPROVER_OF_RECORD else "system") for a in POST_APPROVAL_ALLOWLIST} == FIVE


def test_the_list_and_its_entries_are_frozen():
    assert isinstance(POST_APPROVAL_ALLOWLIST, frozenset)
    with pytest.raises(FrozenInstanceError):
        next(iter(POST_APPROVAL_ALLOWLIST)).field = "u_proposed_intent"  # type: ignore[misc]


def test_actor_kinds_are_exactly_two():
    assert {k.value for k in ActorKind} == {"approver_of_record", "system"}


def test_the_agent_exclusions_are_a_separate_list_that_does_not_overlap():
    assert not {(a.table, a.field) for a in POST_APPROVAL_ALLOWLIST} & pa.AGENT_OWNED_FIELDS
    assert pa.AGENT_OWNED_FIELDS == {("sc_req_item", "u_ig_state"), ("sc_req_item", "state"), ("sc_req_item", "u_intent_hash")}


# ----- Each triple is ignored -----


@pytest.mark.parametrize("table,field,actor", sorted(FIVE))
def test_each_triple_is_ignored_after_the_decision(table, field, actor):
    e = event(table, field, ACTORS[actor])
    assert ignorable(e)
    assert blocking_events([e], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT) == []


@pytest.mark.parametrize("table,field,actor", sorted(FIVE))
def test_the_same_second_as_the_decision_counts_as_after_and_is_ignorable(table, field, actor):
    assert ignorable(event(table, field, ACTORS[actor], at=DECIDED))
    assert ignorable(event(table, field, ACTORS[actor], at=DECIDED + timedelta(milliseconds=900)))


# ----- Nothing else is ignored: the full matrix, against an independent expectation -----

TABLES = ["sc_req_item", "sysapproval_approver", "sc_request", "sc_item_option", "sys_attachment", "sys_journal_field"]
FIELDS = ["approval", "approval_source", "approval_history", "approval_set", "u_proposed_intent", "u_intent_hash",
          "u_ig_state", "state", "stage", "assignment_group", "comments", "work_notes", "port", "short_description", "value"]  # fmt: skip


@pytest.mark.parametrize("table,field,actor", list(itertools.product(TABLES, FIELDS, ACTORS)))
def test_only_the_five_triples_are_ignored_and_only_for_those_actors(table, field, actor):
    assert ignorable(event(table, field, ACTORS[actor])) == ((table, field, actor) in FIVE)


@pytest.mark.parametrize("by", ["System", "SYSTEM", "system ", " system", "sys-tem", "", "system.admin"])
def test_system_means_exactly_system(by):
    assert not ignorable(event("sc_req_item", "approval_history", by))


@pytest.mark.parametrize("by", ["Ravi.Sharma", "ravi.sharma ", "ravi", "ravi.sharma2"])
def test_the_approver_must_match_the_record_exactly(by):
    assert not ignorable(event("sc_req_item", "approval", by))


@pytest.mark.parametrize("table,field", [("sc_request", "approval"), ("sc_request", "approval_set"), ("sc_request", "approval_history"),
                                         ("sc_req_item", "approval_source"), ("sysapproval_approver", "approval"),
                                         ("sysapproval_approver", "approval_history"), ("sc_item_option", "approval")])  # fmt: skip
@pytest.mark.parametrize("by", [APPROVER, "system"])
def test_a_matching_field_on_another_table_is_not_ignored(table, field, by):
    assert not ignorable(event(table, field, by))


def test_the_approval_source_field_is_ignored_for_the_approver_only_not_for_system():
    assert ignorable(event("sysapproval_approver", "approval_source", APPROVER))
    assert not ignorable(event("sysapproval_approver", "approval_source", "system"))


@pytest.mark.parametrize("field", ["u_proposed_intent", "u_intent_hash", "u_ig_state", "state", "short_description", "assignment_group"])
def test_other_fields_by_the_approver_are_not_ignored(field):
    assert not ignorable(event("sc_req_item", field, APPROVER))


def test_a_catalog_variable_change_is_never_ignored_whoever_makes_it():
    for by in (APPROVER, "system", REQUESTER, AGENT):
        assert not ignorable(event("sc_item_option", "port", by, kind=ChangeKind.VARIABLE))
        assert not ignorable(event("sc_item_option", "approval", by, kind=ChangeKind.VARIABLE))


@pytest.mark.parametrize("kind", [ChangeKind.COMMENT, ChangeKind.WORK_NOTE, ChangeKind.ATTACHMENT, ChangeKind.ATTACHMENT_DELETED, ChangeKind.VARIABLE])
@pytest.mark.parametrize("table,field,actor", sorted(FIVE))
def test_comments_notes_attachments_and_variables_never_match_even_with_an_allow_listed_field_name(kind, table, field, actor):
    assert not ignorable(event(table, field, ACTORS[actor], kind=kind))


def test_an_event_without_a_field_is_never_ignored():
    assert not ignorable(event("sc_req_item", None, "system"))
    assert not ignorable(event("sc_req_item", "", "system"))


# ----- The approver of record -----


def user(name):
    return UserRef(sys_id=name.ljust(32, "0")[:32], user_name=name)


def evidence(*records):
    return ApprovalEvidence(ticket=TicketRef(sys_id="b" * 32, number="RITM0010009"), requester=user(REQUESTER),
                            requested_for=user(REQUESTER), approvals=list(records))  # fmt: skip


def record(name, state=ApprovalState.APPROVED):
    return ApprovalRecord(sys_id=name.ljust(32, "1")[:32], state=state, approver=user(name), decided_at=DECIDED, decided_by=name)


def test_the_approver_of_record_is_the_single_approved_record():
    assert approver_of_record(evidence(record(APPROVER))) == APPROVER


@pytest.mark.parametrize("records", [
    [],
    [record(APPROVER, ApprovalState.REQUESTED)],
    [record(APPROVER, ApprovalState.REJECTED)],
    [record(APPROVER), record("priya")],
])  # fmt: skip
def test_there_is_no_approver_of_record_unless_exactly_one_record_is_approved(records):
    assert approver_of_record(evidence(*records)) is None


def test_without_an_approver_of_record_the_approver_triples_do_not_apply_but_the_system_ones_still_do():
    assert not ignorable(event("sc_req_item", "approval", APPROVER), approver=None)
    assert not ignorable(event("sysapproval_approver", "approval_source", APPROVER), approver=None)
    assert ignorable(event("sc_req_item", "approval_history", "system"), approver=None)


def test_an_event_by_someone_else_than_the_recorded_approver_is_not_ignored():
    assert not ignorable(event("sc_req_item", "approval", "priya"), approver=APPROVER)
    assert not ignorable(event("sc_req_item", "approval", APPROVER), approver="priya")


# ----- Before the decision -----


@pytest.mark.parametrize("table,field,actor", sorted(FIVE))
def test_an_event_before_the_decision_is_not_ignorable_and_not_blocking(table, field, actor):
    before = event(table, field, ACTORS[actor], at=DECIDED - timedelta(seconds=1))
    assert not ignorable(before)  # the exception does not apply to it
    assert blocking_events([before], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT) == []  # not after approval


def test_an_unrelated_event_before_the_decision_does_not_block():
    old = event("sc_item_option", "port", REQUESTER, kind=ChangeKind.VARIABLE, at=DECIDED - timedelta(minutes=5))
    assert blocking_events([old], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT) == []


def test_an_unlisted_event_in_the_decision_second_blocks():
    e = event("sc_req_item", "u_proposed_intent", REQUESTER, at=DECIDED)
    assert blocking_events([e], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT) == [e]


def test_blocking_events_needs_an_aware_decision_time():
    with pytest.raises(ValueError):
        blocking_events([], decided_at=datetime(2026, 1, 1), approver_user_name=None, agent_user_name=AGENT)


# ----- Agent-owned writes (separate rule) -----


@pytest.mark.parametrize("field", ["u_ig_state", "state", "u_intent_hash"])
def test_the_agents_own_fields_are_excluded_only_when_the_agent_wrote_them(field):
    assert is_agent_owned(event("sc_req_item", field, AGENT), AGENT)
    for other in (REQUESTER, APPROVER, "system", ADMIN):
        assert not is_agent_owned(event("sc_req_item", field, other), AGENT)


@pytest.mark.parametrize("field", ["u_proposed_intent", "assignment_group", "approval", "short_description"])
def test_other_fields_written_by_the_agent_still_block(field):
    e = event("sc_req_item", field, AGENT)
    assert not is_agent_owned(e, AGENT)
    assert blocking_events([e], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT) == [e]


def test_the_agents_work_notes_are_excluded_but_not_its_comments_nor_other_peoples_notes():
    assert is_agent_owned(event("sc_req_item", "work_notes", AGENT, kind=ChangeKind.WORK_NOTE), AGENT)
    assert not is_agent_owned(event("sc_req_item", "comments", AGENT, kind=ChangeKind.COMMENT), AGENT)
    assert not is_agent_owned(event("sc_req_item", "work_notes", REQUESTER, kind=ChangeKind.WORK_NOTE), AGENT)
    assert not is_agent_owned(event("sc_request", "work_notes", AGENT, kind=ChangeKind.WORK_NOTE), AGENT)


def test_agent_owned_fields_on_another_table_still_block():
    assert not is_agent_owned(event("sc_request", "state", AGENT), AGENT)


def test_the_two_exclusion_rules_do_not_leak_into_each_other():
    # the agent writing an allow-listed field is not covered by the allow-list (it is neither system nor the approver)
    assert not ignorable(event("sc_req_item", "approval_history", AGENT))
    # and the approver writing an agent-owned field is not covered by the agent rule
    assert not is_agent_owned(event("sc_req_item", "u_ig_state", APPROVER), AGENT)


# ----- Regression: what the real instance wrote for RITM0010009 -----


def observed():
    t = lambda h, m, s: datetime(2026, 11, 22, h, m, s, tzinfo=timezone.utc)  # noqa: E731
    return [
        ChangeEvent(kind=ChangeKind.APPROVAL, table="sysapproval_approver", record_sys_id="1530eb00" + "0" * 24, field="approval_source", at=t(8, 30, 59), by=APPROVER),
        ChangeEvent(kind=ChangeKind.FIELD, table="sc_req_item", record_sys_id="d120e700" + "0" * 24, field="approval", at=t(8, 31, 0), by=APPROVER),
        ChangeEvent(kind=ChangeKind.FIELD, table="sc_req_item", record_sys_id="d120e700" + "0" * 24, field="approval_history", at=t(8, 31, 0), by="system"),
        ChangeEvent(kind=ChangeKind.FIELD, table="sc_req_item", record_sys_id="d120e700" + "0" * 24, field="approval_set", at=t(8, 31, 0), by="system"),
    ]  # fmt: skip


def test_the_observed_event_list_for_ritm0010009_has_no_blocking_events():
    approved = evidence(record(APPROVER))
    assert blocking_events(observed(), decided_at=DECIDED, approver_user_name=approver_of_record(approved), agent_user_name=AGENT) == []


def test_the_observed_list_plus_one_real_change_blocks_on_exactly_that_change():
    comment = ChangeEvent(kind=ChangeKind.COMMENT, table="sc_req_item", record_sys_id="d120e700" + "0" * 24, field="comments",
                          at=DECIDED + timedelta(seconds=5), by=REQUESTER)  # fmt: skip
    rewrite = event("sc_req_item", "u_proposed_intent", APPROVER, at=DECIDED + timedelta(seconds=6))
    blocked = blocking_events([*observed(), comment, rewrite], decided_at=DECIDED, approver_user_name=APPROVER, agent_user_name=AGENT)
    assert blocked == [comment, rewrite]


def test_the_observed_list_blocks_when_the_approver_of_record_is_someone_else():
    blocked = blocking_events(observed(), decided_at=DECIDED, approver_user_name="priya", agent_user_name=AGENT)
    assert {(e.table, e.field, e.by) for e in blocked} == {("sysapproval_approver", "approval_source", APPROVER), ("sc_req_item", "approval", APPROVER)}
