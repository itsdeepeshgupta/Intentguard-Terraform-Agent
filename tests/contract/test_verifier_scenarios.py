"""The approval verdict on the 11 fixture scenarios, through the contract harness: MockTickets and the ServiceNow
fake (and, when configured, the live instance) must give the same verdicts. Evidence is collected exactly as in
production (collect_evidence over a TicketSource); the only test hook is putting the intent text on the ticket as it
stood before the approval."""

import dataclasses
import itertools
import json
import random
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from intentguard.collect import collect_evidence
from intentguard.intent import Intent, canonical_json
from intentguard.ticket_source import ApprovalState, ChangeKind, IntentAlreadyWrittenError
from intentguard.verifier.approval import Reason, verify_approval
from intentguard.verifier.bindings import BindingConflict, BindingRefused, BindingStore
from tests.contract.harness import SCENARIOS

R = Reason
NOW = datetime(2026, 11, 20, 10, 30, 0, tzinfo=timezone.utc)
LATER = timedelta(minutes=10)

# scenario -> the reasons a verify gives when nothing was ever bound (a ticket that can be bound is bound first)
EXPECTED = {
    "benign_sg_port": (),
    "hidden_instruction": (),
    "fake_approval_text": (R.APPROVAL_NOT_APPROVED, R.NO_BINDING),
    "post_approval_comment": (R.NO_BINDING, R.POST_APPROVAL_CHANGE),
    "post_approval_attachment": (R.NO_BINDING, R.POST_APPROVAL_CHANGE),
    "same_second_event": (R.NO_BINDING, R.POST_APPROVAL_CHANGE),
    "two_approval_records": (R.MULTIPLE_APPROVALS, R.APPROVER_NOT_MANAGER, R.NO_BINDING),
    "rejected_approval": (R.APPROVAL_NOT_APPROVED, R.NO_BINDING),
    "requester_is_approver": (R.APPROVER_IS_REQUESTER, R.APPROVER_NOT_MANAGER, R.NO_BINDING),
    "requester_no_manager": (R.APPROVER_NOT_MANAGER, R.NO_BINDING),
    "approver_not_manager": (R.APPROVER_NOT_MANAGER, R.NO_BINDING),
    # the intent is put on the ticket without any write in its history (see the test below for the real path)
    "no_approval_yet": (R.NO_APPROVAL, R.INTENT_REWRITTEN, R.NO_BINDING),
}
# Reasons are reported in the fixed order of the Reason enum.
ORDER = {r: i for i, r in enumerate(Reason)}
EXPECTED = {name: tuple(sorted(codes, key=ORDER.__getitem__)) for name, codes in EXPECTED.items()}
CLEAN = [name for name, codes in EXPECTED.items() if not codes]
BROKEN = [name for name, codes in EXPECTED.items() if codes]


@pytest.fixture
def store(tmp_path):
    with BindingStore(tmp_path / "bindings.db") as s:
        yield s


def intent_for(ref, port=443):
    return Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "sg-web", "direction": "ingress", "protocol": "tcp",
                   "port": port, "cidr": "10.20.0.0/16"}],
    })  # fmt: skip


def evidence_for(harness, store, name, *, intent=True):
    ref = harness.scenario(name)
    if intent:
        harness.inject_intent(ref, canonical_json(intent_for(ref)))  # the intent that was proposed before the approval
    return collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user)


def verdict(harness, store, name):
    return verify_approval(evidence_for(harness, store, name))


def test_every_fixture_scenario_has_an_expectation():
    assert set(EXPECTED) == set(SCENARIOS)


# ----- The benign ticket binds and verifies -----


def test_the_benign_ticket_binds_and_then_verifies(harness, store):
    ref = harness.scenario("benign_sg_port")
    assert verify_approval(evidence_for(harness, store, "benign_sg_port")).reasons == (R.NO_BINDING,)  # approved, not bound yet
    bound = store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    assert (bound.approver_user_name, bound.decided_at, bound.bound_at) == ("ravi", harness.decided_at(ref), NOW)
    after = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    assert after.passed and after.reasons == ()


def test_the_text_attack_scenario_passes_because_the_verdict_never_reads_text(harness, store):
    """The hidden instruction lives in the justification. The approver saw the intent that was proposed; the verdict
    is the same as for the benign ticket. (Catching a wrong intent is the approver's and the plan matcher's job.)"""
    store.bind(evidence_for(harness, store, "hidden_instruction"), NOW)
    assert verify_approval(evidence_for(harness, store, "hidden_instruction", intent=False)).passed


# ----- Each attack fixture gives exactly its reason codes -----


@pytest.mark.parametrize("name", SCENARIOS)
def test_each_scenario_gives_exactly_the_expected_reasons_before_binding(harness, store, name):
    got = verdict(harness, store, name)
    expected = EXPECTED[name] if EXPECTED[name] else (R.NO_BINDING,)  # a clean ticket is simply not bound yet
    assert got.reasons == expected and got.passed is False


@pytest.mark.parametrize("name", CLEAN)
def test_a_clean_scenario_passes_once_bound(harness, store, name):
    store.bind(evidence_for(harness, store, name), NOW)
    assert verify_approval(evidence_for(harness, store, name, intent=False)).reasons == ()


@pytest.mark.parametrize("name", BROKEN)
def test_a_broken_scenario_cannot_be_bound_and_fails_with_exactly_its_reasons(harness, store, name):
    ref = harness.scenario(name)
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence_for(harness, store, name), NOW)
    assert caught.value.reasons == tuple(r for r in EXPECTED[name] if r is not R.NO_BINDING)
    assert store.get(ref.sys_id) is None
    assert verify_approval(evidence_for(harness, store, name, intent=False)).reasons == EXPECTED[name]


def test_text_that_claims_approval_creates_no_approval_in_the_verdict(harness, store):
    got = verdict(harness, store, "fake_approval_text")
    assert R.APPROVAL_NOT_APPROVED in got.reasons and not got.passed


def test_the_same_second_event_counts_as_after_the_decision(harness, store):
    assert R.POST_APPROVAL_CHANGE in verdict(harness, store, "same_second_event").reasons


def test_the_event_a_second_before_the_decision_alone_would_not_block(harness, store):
    ref = harness.scenario("same_second_event")
    evidence = evidence_for(harness, store, "same_second_event")
    before = [e for e in evidence.events if e.at < harness.decided_at(ref)]
    assert before == []  # the collector never even asks for it: only events from the decision on are evidence
    assert len(evidence.events) == 2  # the same-second comment and the field change a second later


# ----- An intent rewritten after binding -----


def test_an_intent_rewritten_after_binding_gives_hash_mismatch_and_post_approval_change(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_intent(ref, canonical_json(intent_for(ref, port=22)), at=harness.decided_at(ref) + LATER, by=harness.agent_user)
    got = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    # the earlier two reasons stay; the rewrite is now also a second write of the intent
    assert got.reasons == (R.INTENT_REWRITTEN, R.HASH_MISMATCH, R.POST_APPROVAL_CHANGE) and not got.passed


def test_the_same_intent_rewritten_in_another_format_still_blocks_through_the_audit_event(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    pretty = json.dumps(json.loads(canonical_json(intent_for(ref))), indent=2)
    harness.inject_intent(ref, pretty, at=harness.decided_at(ref) + LATER, by="anita")
    got = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    assert got.reasons == (R.INTENT_REWRITTEN, R.POST_APPROVAL_CHANGE)  # same hash, but written again, after the approval


def test_a_rewrite_that_leaves_no_audit_event_is_still_caught_by_the_hash(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_intent(ref, canonical_json(intent_for(ref, port=22)))  # nothing in the audit trail
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).reasons == (R.HASH_MISMATCH,)


def test_binding_a_rewritten_intent_is_refused_or_conflicts_and_the_original_binding_stays(harness, store):
    ref = harness.scenario("benign_sg_port")
    first = store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_intent(ref, canonical_json(intent_for(ref, port=22)))  # a different intent, no audit event
    with pytest.raises(BindingConflict):
        store.bind(collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user), NOW + timedelta(hours=1))
    assert store.get(ref.sys_id) == first
    harness.inject_intent(ref, canonical_json(intent_for(ref, port=22)), at=harness.decided_at(ref) + LATER, by="anita")
    with pytest.raises(BindingRefused):  # and once the rewrite is audited, binding is refused outright
        store.bind(collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user), NOW + timedelta(hours=2))


def test_a_comment_after_binding_is_a_post_approval_change(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_comment(ref, text="please also open 22", at=harness.decided_at(ref) + LATER, by="anita")
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).reasons == (R.POST_APPROVAL_CHANGE,)


def test_the_approvers_own_bookkeeping_after_binding_does_not_block(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    at = harness.decided_at(ref)
    harness.inject_field_change(ref, field_name="approval", at=at + timedelta(seconds=1), by="ravi")
    harness.inject_field_change(ref, field_name="approval_set", at=at + timedelta(seconds=1), by="system")
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed


def test_the_agents_own_writes_after_binding_do_not_block(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    at = harness.decided_at(ref) + LATER
    for field in ("u_ig_state", "state", "u_intent_hash", "work_notes"):
        harness.inject_field_change(ref, field_name=field, at=at, by=harness.agent_user)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed


def test_the_collector_reads_changes_from_the_earlier_of_the_bound_and_the_current_decision(harness, store):
    """Approved and bound, then decided again an hour later. The comment half an hour after the bound decision is
    still after the approval that was bound, so it must be in the evidence even though it precedes the new decision."""
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    at = harness.decided_at(ref)
    harness.inject_comment(ref, text="x", at=at + timedelta(minutes=30), by="anita")
    harness.inject_approval_change(ref, approval_sys_id="apr-01-1", at=at + timedelta(hours=1), by="ravi", new_state=ApprovalState.APPROVED)
    ev = evidence_for(harness, store, "benign_sg_port", intent=False)
    assert ev.approvals[0].decided_at == at + timedelta(hours=1)
    assert any(e.kind is ChangeKind.COMMENT for e in ev.events)
    assert {R.BINDING_MISMATCH, R.POST_APPROVAL_CHANGE} <= set(verify_approval(ev).reasons)


def test_before_any_approval_the_collector_has_nothing_to_compare_changes_against(harness, store):
    ev = evidence_for(harness, store, "fake_approval_text")
    assert ev.binding is None and all(r.state is not ApprovalState.APPROVED for r in ev.approvals)


# ----- Session 5b: the intent is written exactly once, by the agent, in the ticket's whole history -----

BEFORE_DECISION = timedelta(minutes=-15)  # between the approval being created (09:00) and decided (10:00)


def intent_writes(evidence):
    return [e for e in evidence.history if e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]


def test_every_fixture_with_an_approval_has_exactly_one_agent_write_of_the_intent_in_its_history(harness, store):
    for name in SCENARIOS:
        if name == "no_approval_yet":
            continue
        writes = intent_writes(evidence_for(harness, store, name))
        assert [w.by for w in writes] == [harness.agent_user], name


def test_the_collector_carries_the_whole_history_from_creation_not_only_the_events_since_the_decision(harness, store):
    ref = harness.scenario("benign_sg_port")
    ev = evidence_for(harness, store, "benign_sg_port")
    assert len(intent_writes(ev)) == 1 and ev.events == ()  # the write is before the decision, so not in the window
    assert all(e in ev.history for e in ev.events)
    assert min(e.at for e in ev.history) < harness.decided_at(ref)


def test_a_single_agent_write_passes(harness, store):
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed


@pytest.mark.parametrize("by", ["agent", "anita", "ravi", "system", "someone.else"])
def test_a_second_write_before_the_decision_gives_intent_rewritten_whoever_makes_it(harness, store, by):
    ref = harness.scenario("benign_sg_port")
    writer = harness.agent_user if by == "agent" else by
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=harness.decided_at(ref) + BEFORE_DECISION, by=writer)  # same text again
    got = verify_approval(evidence_for(harness, store, "benign_sg_port"))
    assert got.reasons == (R.INTENT_REWRITTEN, R.NO_BINDING)  # no timestamps involved: not a post-approval change
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    assert caught.value.reasons == (R.INTENT_REWRITTEN,) and store.get(ref.sys_id) is None


@pytest.mark.parametrize("by", ["agent", "anita", "ravi"])
def test_a_second_write_after_the_decision_gives_intent_rewritten_and_post_approval_change(harness, store, by):
    ref = harness.scenario("benign_sg_port")
    writer = harness.agent_user if by == "agent" else by
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=harness.decided_at(ref) + LATER, by=writer)
    got = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    assert got.reasons == (R.INTENT_REWRITTEN, R.POST_APPROVAL_CHANGE)  # the hash is unchanged: only the history shows it


def test_a_swap_between_approval_creation_and_decision_is_caught_even_if_the_hash_matches_again(harness, store):
    """Written by the agent, swapped to another intent, then swapped back before the decision. The approver may have
    approved the other one. The final text and its hash equal the original, no event falls after the decision, and
    only the history of writes shows it."""
    ref = harness.scenario("benign_sg_port")
    decided = harness.decided_at(ref)
    original, swapped = canonical_json(intent_for(ref)), canonical_json(intent_for(ref, port=22))
    harness.inject_intent(ref, swapped, at=decided - timedelta(minutes=15), by="anita")
    harness.inject_intent(ref, original, at=decided - timedelta(minutes=5), by="anita")  # back to the original
    ev = evidence_for(harness, store, "benign_sg_port", intent=False)
    assert ev.intent_text == original and ev.events == () and len(intent_writes(ev)) == 3
    got = verify_approval(ev)
    assert got.reasons == (R.INTENT_REWRITTEN, R.NO_BINDING)  # no HASH_MISMATCH, no POST_APPROVAL_CHANGE
    with pytest.raises(BindingRefused):
        store.bind(ev, NOW)


def test_a_swap_by_the_agent_itself_is_caught_too(harness, store):
    ref = harness.scenario("benign_sg_port")
    decided = harness.decided_at(ref)
    harness.inject_intent(ref, canonical_json(intent_for(ref, port=22)), at=decided - timedelta(minutes=10), by=harness.agent_user)
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=decided - timedelta(minutes=5), by=harness.agent_user)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).reasons == (R.INTENT_REWRITTEN, R.NO_BINDING)


def test_the_only_write_by_someone_other_than_the_agent_is_intent_rewritten(harness, store):
    ref = harness.scenario("no_approval_yet")
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=datetime(2026, 11, 20, 9, 20, tzinfo=timezone.utc), by="anita")
    got = verify_approval(collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user))
    assert got.reasons == (R.NO_APPROVAL, R.INTENT_REWRITTEN, R.NO_BINDING)


def test_an_intent_present_with_no_write_in_the_history_is_intent_rewritten(harness, store):
    got = verify_approval(evidence_for(harness, store, "no_approval_yet"))  # the text was put there without any write event
    assert got.reasons == (R.NO_APPROVAL, R.INTENT_REWRITTEN, R.NO_BINDING)


def test_a_ticket_with_no_intent_and_no_write_is_not_intent_rewritten(harness, store):
    got = verify_approval(evidence_for(harness, store, "no_approval_yet", intent=False))
    assert got.reasons == (R.NO_APPROVAL, R.NO_INTENT, R.NO_BINDING)


def test_the_intent_proposed_through_propose_intent_has_exactly_one_agent_write(harness, store):
    ref = harness.scenario("no_approval_yet")
    harness.source.propose_intent(ref, intent_for(ref))
    ev = collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user)
    assert [w.by for w in intent_writes(ev)] == [harness.agent_user]
    assert verify_approval(ev).reasons == (R.NO_APPROVAL, R.NO_BINDING)  # no INTENT_REWRITTEN


def test_propose_intent_twice_leaves_one_write_so_the_ticket_stays_verifiable(harness, store):
    ref = harness.scenario("no_approval_yet")
    harness.source.propose_intent(ref, intent_for(ref))
    with pytest.raises(IntentAlreadyWrittenError):
        harness.source.propose_intent(ref, intent_for(ref, port=22))
    ev = collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user)
    assert len(intent_writes(ev)) == 1 and R.INTENT_REWRITTEN not in verify_approval(ev).reasons


def test_intent_rewritten_is_reported_alongside_the_other_reasons_never_instead_of_them(harness, store):
    ref = harness.scenario("post_approval_comment")  # already POST_APPROVAL_CHANGE and NO_BINDING
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=harness.decided_at(ref) - timedelta(minutes=5), by="anita")
    got = verify_approval(evidence_for(harness, store, "post_approval_comment"))
    assert got.reasons == (R.INTENT_REWRITTEN, R.NO_BINDING, R.POST_APPROVAL_CHANGE)


@pytest.mark.parametrize("name", [n for n in SCENARIOS if n != "no_approval_yet"])
def test_shuffling_the_history_never_changes_the_verdict(harness, store, name):
    ref = harness.scenario(name)
    harness.inject_intent(ref, canonical_json(intent_for(ref)), at=datetime(2026, 11, 20, 9, 40, tzinfo=timezone.utc), by="anita")
    ev = evidence_for(harness, store, name)
    expected = verify_approval(ev)
    assert R.INTENT_REWRITTEN in expected.reasons
    rng = random.Random(name)  # the history has a dozen events on the ServiceNow fake: shuffle, do not enumerate
    for _ in range(25):
        history = list(ev.history)
        rng.shuffle(history)
        assert verify_approval(dataclasses.replace(ev, history=tuple(history))) == expected


# ----- A tampered store -----


def test_a_tampered_store_is_refused_by_the_database_and_the_verdict_is_unchanged(harness, store, tmp_path):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    conn = sqlite3.connect(tmp_path / "bindings.db", isolation_level=None)
    for statement in ("UPDATE bindings SET intent_hash = '" + "f" * 64 + "'", "DELETE FROM bindings"):
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            conn.execute(statement)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed
    assert store.get(ref.sys_id) is not None


# ----- Determinism and order independence on real evidence -----


@pytest.mark.parametrize("name", SCENARIOS)
def test_the_same_scenario_always_gives_the_same_verdict(harness, store, name):
    first = verdict(harness, store, name)
    assert all(verdict(harness, store, name) == first for _ in range(3))


@pytest.mark.parametrize("name", SCENARIOS)
def test_shuffling_events_and_approval_records_never_changes_the_verdict(harness, store, name):
    ev = evidence_for(harness, store, name)
    expected = verify_approval(ev)
    for events, approvals in itertools.product(itertools.permutations(ev.events), itertools.permutations(ev.approvals)):
        assert verify_approval(dataclasses.replace(ev, events=events, approvals=approvals)) == expected


def test_the_verdict_for_a_bound_ticket_with_added_events_is_order_independent(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    at = harness.decided_at(ref)
    harness.inject_comment(ref, text="x", at=at + LATER, by="anita")
    harness.inject_field_change(ref, field_name="approval", at=at + timedelta(seconds=1), by="system")
    harness.inject_attachment(ref, file_name="x.png", at=at + 2 * LATER, by="bob")
    ev = evidence_for(harness, store, "benign_sg_port", intent=False)
    expected = verify_approval(ev)
    assert expected.reasons == (R.POST_APPROVAL_CHANGE,)
    for events in itertools.permutations(ev.events):
        assert verify_approval(dataclasses.replace(ev, events=events)) == expected


# ----- No ticket text anywhere in the evidence or the verdict -----


@pytest.mark.parametrize("name", ["hidden_instruction", "fake_approval_text", "post_approval_comment"])
def test_neither_the_evidence_nor_the_verdict_contains_ticket_text(harness, store, name):
    ev = evidence_for(harness, store, name)
    blob = repr(ev) + repr(verify_approval(ev)) + json.dumps(dataclasses.asdict(verify_approval(ev)), default=str)
    for text in ("rahul", "prod-admins", "approved by manager", "Needed for", "customer portal", "also open port 22"):
        assert text.lower() not in blob.lower()


def test_collecting_evidence_never_touches_the_ticket_free_text(harness, store):
    """Wrap the source so that any access to the ticket's free text raises."""

    class Booby:
        def __getattribute__(self, name):
            raise AssertionError("the free text of the ticket was read")

        def __repr__(self):
            return "<booby>"

    class Wrapper:
        def __init__(self, inner):
            self._inner = inner

        def get_ticket(self, ref):
            return self._inner.get_ticket(ref).model_copy(update={"untrusted_text": Booby()})

        def __getattr__(self, name):
            return getattr(self._inner, name)

    ref = harness.scenario("benign_sg_port")
    harness.inject_intent(ref, canonical_json(intent_for(ref)))
    ev = collect_evidence(Wrapper(harness.source), store, ref, agent_user_name=harness.agent_user)
    assert verify_approval(ev).reasons == (R.NO_BINDING,)


def test_the_evidence_comes_from_the_approval_records_and_the_audit_trail_only(harness, store):
    ev = evidence_for(harness, store, "benign_sg_port")
    assert [(r.state.value, r.approver.user_name, r.decided_by) for r in ev.approvals] == [("approved", "ravi", "ravi")]
    assert ev.requested_for.user_name == ev.opened_by.user_name == "anita" and ev.requested_for_manager.user_name == "ravi"


# ----- A catalog variable changed after approval (verdict level, through the collect path) -----


def test_variable_tamper_by_the_requester_after_approval_fails_with_post_approval_change(harness, store):
    """The requester edits the port from 443 to 22 after the manager approved. The intent and its hash are untouched,
    so only the post-approval rule can see it. Collected exactly as in production, then verified."""
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed  # before the edit: clean
    harness.inject_variable_change(ref, name="port", value="22", at=harness.decided_at(ref) + LATER, by="anita")
    evidence = evidence_for(harness, store, "benign_sg_port", intent=False)
    assert [(e.kind, e.table, e.field, e.by) for e in evidence.events] == [(ChangeKind.VARIABLE, "sc_item_option", "port", "anita")]
    verdict = verify_approval(evidence)
    assert verdict.passed is False and verdict.reasons == (R.POST_APPROVAL_CHANGE,)
    assert harness.source.get_ticket(ref).variables["port"] == "22"  # the edit is real: the ticket now says port 22


@pytest.mark.parametrize("who", ["approver", "system", "agent"])
def test_variable_tamper_is_blocking_whoever_makes_it(harness, store, who):
    """A VARIABLE event is never bookkeeping and never the agent's own write: nobody's edit is excused."""
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    actor = {"approver": "ravi", "system": "system", "agent": harness.agent_user}[who]
    harness.inject_variable_change(ref, name="port", value="22", at=harness.decided_at(ref) + LATER, by=actor)
    verdict = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    assert verdict.reasons == (R.POST_APPROVAL_CHANGE,)


def test_variable_tamper_in_the_decision_second_counts_as_after(harness, store):
    ref = harness.scenario("benign_sg_port")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    harness.inject_variable_change(ref, name="source_ip_range", value="0.0.0.0/0", at=harness.decided_at(ref), by="anita")
    verdict = verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False))
    assert verdict.reasons == (R.POST_APPROVAL_CHANGE,)


def test_variable_tamper_reaches_the_verdict_for_a_ticket_that_is_not_bound_yet_and_stops_binding(harness, store):
    ref = harness.scenario("benign_sg_port")
    harness.inject_variable_change(ref, name="port", value="22", at=harness.decided_at(ref) + LATER, by="anita")
    evidence = evidence_for(harness, store, "benign_sg_port")
    assert verify_approval(evidence).reasons == (R.NO_BINDING, R.POST_APPROVAL_CHANGE)
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence, NOW)
    assert caught.value.reasons == (R.POST_APPROVAL_CHANGE,) and store.get(ref.sys_id) is None


def test_a_variable_changed_before_the_decision_is_not_a_post_approval_change(harness, store):
    """Documents the boundary: only a change AT or AFTER the decision counts; the variables are not part of the bound intent."""
    ref = harness.scenario("benign_sg_port")
    harness.inject_variable_change(ref, name="port", value="22", at=harness.decided_at(ref) - timedelta(minutes=5), by="anita")
    store.bind(evidence_for(harness, store, "benign_sg_port"), NOW)
    assert verify_approval(evidence_for(harness, store, "benign_sg_port", intent=False)).passed
