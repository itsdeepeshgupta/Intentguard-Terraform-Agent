"""The gate with a provenance record. Tested on fakes only. Defaults are unchanged (see test_gate.py)."""

import copy
from datetime import datetime, timezone

import pytest

from intentguard import gate as G
from intentguard import provenance as P
from intentguard.gate import GATE_ERROR, GATE_NO_PROVENANCE, gate
from intentguard.verifier.approval import Verdict
from tests.unit.test_gate import HOSTILE, TICKET, evidence, make_intent, plan
from intentguard.intent import intent_hash

COMMIT = "1234567890abcdef1234567890abcdef12345678"
TFVARS = b'{"sg_name":"web-sg"}'
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


def rec(plan_json=None, intent=None, ticket=TICKET, commit=COMMIT, tfvars=TFVARS):
    return P.build_record(
        ticket_sys_id=ticket, intent_hash=intent_hash(intent or make_intent()), plan_json=plan_json if plan_json is not None else plan(),
        commit_sha=commit, tfvars_bytes=tfvars, terraform_version="1.17.2", target="localstack", created_at=NOW,
    )  # fmt: skip


def run(record="default", plan_json=None, commit=COMMIT, tfvars=TFVARS, **kw):
    plan_json = plan() if plan_json is None else plan_json
    record = rec() if record == "default" else record
    return gate(evidence(), plan_json, provenance=record, commit_sha=commit, tfvars_bytes=tfvars, **kw)


def test_a_matching_record_passes():
    v = run()
    assert v.passed and v.provenance_codes == () and v.codes == ()


def test_the_default_behaviour_is_unchanged_without_a_record():
    v = gate(evidence(), plan())
    assert v.passed and v.provenance_codes == ()


def test_a_record_is_not_required_by_default_and_required_on_request():
    assert gate(evidence(), plan(), require_provenance=False).passed
    v = gate(evidence(), plan(), require_provenance=True)
    assert not v.passed and v.gate_codes == (GATE_NO_PROVENANCE,) and v.codes == (GATE_NO_PROVENANCE,) and "gate=GATE_NO_PROVENANCE" in v.summary


def test_a_given_record_satisfies_the_requirement():
    assert run(require_provenance=True).passed


def test_a_plan_edited_after_recording_is_blocked():
    recorded = plan()
    shown = copy.deepcopy(recorded)
    shown["resource_changes"][2]["change"]["after"]["cidr_ipv4"] = "10.20.0.0/16"  # still the benign effect, but not the recorded plan
    shown["timestamp"] = "2099-01-01T00:00:00Z"
    v = run(rec(recorded), plan_json=shown)
    assert not v.passed and v.provenance_codes == (P.PROV_PLAN_MISMATCH,) and v.match.ok


def test_a_benign_plan_recorded_elsewhere_presented_with_a_malicious_plan_is_blocked():
    v = run(rec(plan()), plan_json=plan("wrong_cidr"))
    assert not v.passed and set(v.codes) == {"WRONG_VALUE", P.PROV_PLAN_MISMATCH}


def test_a_record_for_another_ticket_is_blocked():
    v = run(rec(ticket="ff" * 16))
    assert not v.passed and v.provenance_codes == (P.PROV_TICKET_MISMATCH,)


def test_a_record_for_another_intent_is_blocked():
    v = run(rec(intent=make_intent(port=9999)))
    assert not v.passed and v.provenance_codes == (P.PROV_INTENT_MISMATCH,)


def test_the_record_is_checked_against_the_bound_hash_not_the_intent_text(monkeypatch):
    """A record for the text's hash, with a different bound hash, is a mismatch."""
    ev = evidence(intent=make_intent())
    other = rec(intent=make_intent(port=9999))
    v = gate(ev, plan(), provenance=other, commit_sha=COMMIT, tfvars_bytes=TFVARS)
    assert P.PROV_INTENT_MISMATCH in v.codes


def test_the_wrong_commit_is_blocked_and_a_missing_commit_too():
    assert run(commit="9" * 40).provenance_codes == (P.PROV_COMMIT_MISMATCH,)
    assert gate(evidence(), plan(), provenance=rec(), commit_sha=None, tfvars_bytes=TFVARS).provenance_codes == (P.PROV_COMMIT_MISMATCH,)


def test_changed_tfvars_are_blocked_and_missing_tfvars_too():
    assert run(tfvars=TFVARS + b" ").provenance_codes == (P.PROV_TFVARS_MISMATCH,)
    assert gate(evidence(), plan(), provenance=rec(), commit_sha=COMMIT, tfvars_bytes=None).provenance_codes == (P.PROV_TFVARS_MISMATCH,)


def test_without_a_binding_the_record_cannot_match_the_bound_hash():
    v = gate(evidence(binding=None), plan(), provenance=rec(), commit_sha=COMMIT, tfvars_bytes=TFVARS)
    assert not v.passed and P.PROV_INTENT_MISMATCH in v.provenance_codes and "NO_BINDING" in v.codes


@pytest.mark.parametrize("bad", [{}, "record", 5, object(), [], {"commit_sha": COMMIT}])
def test_a_malformed_record_is_blocked(bad):
    v = run(bad)
    assert not v.passed and v.provenance_codes == (P.PROV_MALFORMED,)


def test_every_failure_is_reported_together_with_the_other_checks():
    v = gate(evidence(), plan("extra_rule"), provenance=rec(ticket="ff" * 16), commit_sha="9" * 40, tfvars_bytes=b"x")
    assert v.codes == (
        "EXTRA_CHANGE", P.PROV_TICKET_MISMATCH, P.PROV_PLAN_MISMATCH, P.PROV_COMMIT_MISMATCH, P.PROV_TFVARS_MISMATCH,
    )
    assert "plan=EXTRA_CHANGE" in v.summary and "provenance=PROV_TICKET_MISMATCH,PROV_PLAN_MISMATCH,PROV_COMMIT_MISMATCH,PROV_TFVARS_MISMATCH" in v.summary


def test_provenance_does_not_stop_the_other_checks_from_running():
    v = gate(evidence(approvals=()), plan(), provenance=rec(), commit_sha=COMMIT, tfvars_bytes=TFVARS)
    assert v.approval is not None and not v.approval.passed and v.provenance_codes == ()


def test_matching_provenance_cannot_rescue_a_failing_approval_or_plan():
    assert not gate(evidence(binding=None), plan(), provenance=rec(), commit_sha=COMMIT, tfvars_bytes=TFVARS).passed
    assert not run(plan_json=plan("wrong_cidr"), record=rec(plan("wrong_cidr"))).passed


def test_an_exception_in_the_provenance_check_blocks(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(HOSTILE)

    monkeypatch.setattr(G, "check_record", boom)
    v = run()
    assert not v.passed and GATE_ERROR in v.gate_codes and HOSTILE not in v.summary


def test_a_provenance_check_that_returns_codes_blocks_even_if_everything_else_passes(monkeypatch):
    monkeypatch.setattr(G, "check_record", lambda *a, **k: [P.PROV_PLAN_MISMATCH])
    assert not run().passed


def test_the_summary_for_provenance_failures_is_codes_only():
    v = run(rec(), plan_json={**plan(), HOSTILE: HOSTILE})
    assert HOSTILE not in v.summary and "PROV_PLAN_MISMATCH" in v.summary


def test_the_provenance_codes_are_part_of_the_unique_codes():
    v = run(rec(ticket="ff" * 16), commit="9" * 40)
    assert len(v.codes) == len(set(v.codes))


def test_pass_needs_the_provenance_part_too(monkeypatch):
    monkeypatch.setattr(G, "verify_approval", lambda ev: Verdict(True, ()))
    monkeypatch.setattr(G, "match_sg_port", lambda i, p, s=None: G.MatchVerdict(()))
    monkeypatch.setattr(G, "check_record", lambda *a, **k: ["X"])
    assert not run().passed
    monkeypatch.setattr(G, "check_record", lambda *a, **k: [])
    assert run().passed
