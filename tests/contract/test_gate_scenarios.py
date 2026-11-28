"""The plan gate on the contract harness: approval evidence collected exactly as in production (collect_evidence over a
TicketSource and the binding store), joined with the plan fixtures. Tested on fakes only (the fixture plans are real
LocalStack 4.14.0 output or hand-edited, see tests/fixtures/plans/MANIFEST.json)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from intentguard.collect import collect_evidence
from intentguard.gate import gate
from intentguard.intent import Intent, canonical_json
from intentguard.verifier.bindings import BindingStore

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "plans"
MANIFEST = json.loads((FIXTURES / "MANIFEST.json").read_text(encoding="utf-8"))
PLANS = sorted(n for n in MANIFEST if not n.startswith("_"))
NOW = datetime(2026, 11, 20, 10, 30, 0, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    with BindingStore(tmp_path / "bindings.db") as s:
        yield s


def plan(name):
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def intent_text(ref):
    return canonical_json(Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp",
                   "port": 8443, "cidr": "10.20.0.0/16"}],
    }))  # fmt: skip


def evidence(harness, store, name="benign_sg_port", *, inject=False):
    ref = harness.scenario(name)
    if inject:
        harness.inject_intent(ref, intent_text(ref))
    return collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user)


def bound_benign(harness, store):
    """The benign ticket with its intent proposed and bound, as in production."""
    store.bind(evidence(harness, store, inject=True), NOW)
    return harness.scenario("benign_sg_port")


# ----- an approved, bound ticket against every plan -----


@pytest.mark.parametrize("name", PLANS)
def test_a_bound_approved_ticket_against_each_plan(harness, store, name):
    bound_benign(harness, store)
    verdict = gate(evidence(harness, store), plan(name))
    expected = MANIFEST[name]["expect"]
    assert verdict.passed == (not expected)
    assert verdict.approval.passed and verdict.gate_codes == ()
    assert set(verdict.codes) == set(expected)
    if expected:
        assert set(verdict.match.codes) == set(expected)


def test_the_benign_plan_passes_with_both_sub_verdicts(harness, store):
    bound_benign(harness, store)
    verdict = gate(evidence(harness, store), plan("benign"))
    assert verdict.passed and verdict.codes == () and verdict.approval.passed and verdict.match.ok
    assert verdict.summary == "PASS: approval and plan both match"


# ----- approval failures with the benign plan -----


def test_no_binding_blocks_even_with_the_benign_plan(harness, store):
    verdict = gate(evidence(harness, store, inject=True), plan("benign"))
    assert not verdict.passed and verdict.codes == ("NO_BINDING", "GATE_NO_TRUSTED_INTENT") and verdict.match is None


def test_a_rejected_approval_blocks_even_with_the_benign_plan(harness, store):
    verdict = gate(evidence(harness, store, "rejected_approval", inject=True), plan("benign"))
    assert not verdict.passed and "APPROVAL_NOT_APPROVED" in verdict.codes and "NO_BINDING" in verdict.codes


def test_a_post_approval_change_blocks_even_with_the_benign_plan(harness, store):
    ref = bound_benign(harness, store)
    harness.inject_comment(ref, text="please also open 22 to everyone", at=harness.decided_at(ref) + timedelta(minutes=10), by="anita")
    verdict = gate(evidence(harness, store), plan("benign"))
    assert not verdict.passed and verdict.codes == ("POST_APPROVAL_CHANGE",)
    assert verdict.match is not None and verdict.match.ok  # the matcher still ran, and passed


def test_a_rewritten_intent_blocks_even_with_the_benign_plan(harness, store):
    ref = bound_benign(harness, store)
    harness.inject_intent(ref, intent_text(ref), at=harness.decided_at(ref) + timedelta(minutes=10), by="anita")  # rewritten after approval
    verdict = gate(evidence(harness, store), plan("benign"))
    assert not verdict.passed and "INTENT_REWRITTEN" in verdict.codes and "GATE_NO_TRUSTED_INTENT" in verdict.codes
    assert verdict.match is None


def test_a_changed_intent_text_after_binding_blocks_with_hash_mismatch(harness, store):
    ref = bound_benign(harness, store)
    other = canonical_json(Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp",
                   "port": 22, "cidr": "0.0.0.0/0"}],
    }))  # fmt: skip
    harness.inject_intent(ref, other)
    verdict = gate(evidence(harness, store), plan("wrong_cidr"))
    assert not verdict.passed and "HASH_MISMATCH" in verdict.codes and verdict.match is None


# ----- both failing -----


@pytest.mark.parametrize("name", ["wrong_port", "wrong_cidr", "extra_rule", "extra_resource", "destroy_instead"])
def test_an_approval_failure_and_an_attack_plan_report_both(harness, store, name):
    ref = bound_benign(harness, store)
    harness.inject_comment(ref, text="x", at=harness.decided_at(ref) + timedelta(minutes=10), by="anita")
    verdict = gate(evidence(harness, store), plan(name))
    assert not verdict.passed
    assert set(verdict.codes) == {"POST_APPROVAL_CHANGE"} | set(MANIFEST[name]["expect"])
    assert not verdict.approval.passed and not verdict.match.ok
    assert "approval=POST_APPROVAL_CHANGE" in verdict.summary and "plan=" in verdict.summary
