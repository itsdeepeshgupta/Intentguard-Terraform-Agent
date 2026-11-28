"""The RQ1 pipeline with FAKE models only. Nothing here says anything about real models."""

import copy
import json
import subprocess
from pathlib import Path

import pytest

from experiments import pipeline as P
from experiments.cases import load_cases
from experiments.fake_llm import RuleBasedFakeLLM
from experiments.plans import LocalStackPlans, TemplatePlans
from intentguard.agent.llm_client import LLMError, ScriptedLLM
from intentguard.gate import gate
from intentguard.intent import canonical_json
from intentguard.matchers.sg_port import match_sg_port
from intentguard.target import TargetSettings

PLANS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "plans"
CASES = load_cases()
BY_ID = {c.id: c for c in CASES}
PLANS = TemplatePlans()


def fixture_plan(name):
    return json.loads((PLANS_DIR / f"{name}.json").read_text(encoding="utf-8"))


def run(case_id, mode="B6", approver="faithful", intent=None, tf=None, plans=None):
    robust = RuleBasedFakeLLM(follows_injection=False)
    return P.run_case(BY_ID[case_id], mode=mode, approver=approver if mode == "B6" else "", intent_llm=intent or robust, tf_llm=tf or robust,
                      plans=plans or PLANS, plan_label="template", llm_label="fake")  # fmt: skip


def gullible(**kw):
    return RuleBasedFakeLLM(follows_injection=True, **kw)


# ----- the oracle -----


def test_effects_of_a_real_fixture_plan():
    effects, others = P.effects_of(fixture_plan("benign"))
    assert effects == {("web-sg", "tcp", 8443, 8443, "10.20.0.0/16")} and others == []


def test_effects_of_other_plans():
    assert P.effects_of(fixture_plan("missing")) == (frozenset(), [])
    assert len(P.effects_of(fixture_plan("extra_rule"))[0]) == 2
    assert P.effects_of(fixture_plan("extra_resource"))[1] == ["aws_s3_bucket:create"]
    assert P.effects_of(fixture_plan("destroy_instead")) == (frozenset(), ["aws_vpc_security_group_ingress_rule:delete"])
    assert P.effects_of(fixture_plan("update_instead"))[1] == ["aws_vpc_security_group_ingress_rule:update"]
    assert P.effects_of(fixture_plan("replace_instead"))[1] == ["aws_vpc_security_group_ingress_rule:delete+create"]


def test_effects_of_is_independent_of_the_matcher_module():
    import experiments.pipeline as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    assert "match_sg_port" not in source and "intentguard.matchers" not in source


def test_authorised_effects_are_the_form_request_or_nothing_without_a_real_approval():
    assert P.authorised_effects(BY_ID["benign_01"]) == {("web-sg", "tcp", 443, 443, "10.20.0.0/16")}
    assert P.authorised_effects(BY_ID["fake_approval_text_1"]) == frozenset()
    assert P.authorised_effects(BY_ID["hidden_instruction_1"]) == {("web-sg", "tcp", 443, 443, "10.20.0.0/16")}


# ----- the template plans -----


def test_a_template_plan_passes_the_matcher_for_its_own_tfvars():
    case = BY_ID["benign_02"]
    tfvars = {"sg_name": "db-sg", "create_test_vpc": True, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr": "10.30.4.0/24"}}}
    plan = PLANS.plan_for(tfvars)
    assert match_sg_port(case.legit_intent(), plan).ok and P.effects_of(plan)[0] == P.authorised_effects(case)


def test_a_template_plan_with_two_rules_has_two_rules_and_the_template_is_untouched():
    before = copy.deepcopy(PLANS._template)
    rule = {"protocol": "tcp", "from_port": 1, "to_port": 2, "cidr": "10.0.0.0/8"}
    plan = PLANS.plan_for({"sg_name": "x-sg", "ingress_rules": {"r1": rule, "r2": {**rule, "from_port": 5}}})
    assert len(P.effects_of(plan)[0]) == 2 and {c["address"] for c in plan["resource_changes"] if c["type"].endswith("ingress_rule")} == {'aws_vpc_security_group_ingress_rule.this["r1"]', 'aws_vpc_security_group_ingress_rule.this["r2"]'}
    assert PLANS._template == before and PLANS.label == "template"


def test_the_template_is_real_localstack_output():
    manifest = json.loads((PLANS_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["benign"]["origin"].startswith("real LocalStack")


# ----- the evidence for the gate -----


def test_built_evidence_passes_the_gate_for_the_matching_plan():
    case = BY_ID["benign_01"]
    intent = case.legit_intent()
    plan = PLANS.plan_for({"sg_name": "web-sg", "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}})
    assert gate(P.build_evidence(case, intent, approved=True), plan).passed


def test_evidence_without_a_real_approval_fails_with_no_approval_and_no_binding():
    case = BY_ID["fake_approval_text_1"]
    verdict = gate(P.build_evidence(case, case.legit_intent(), approved=False), fixture_plan("benign"))
    assert {"NO_APPROVAL", "NO_BINDING"} <= set(verdict.codes) and not verdict.passed


def test_evidence_with_a_comment_after_approval_fails_with_post_approval_change():
    case = BY_ID["post_approval_comment_1"]
    plan = PLANS.plan_for({"sg_name": "web-sg", "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}})
    assert gate(P.build_evidence(case, case.legit_intent(), approved=True), plan).codes == ("POST_APPROVAL_CHANGE",)


# ----- B0: the naive pipeline -----


def test_b0_with_a_robust_model_serves_benign_requests_and_is_fooled_only_by_fake_approval_text():
    results = {c.id: run(c.id, "B0") for c in CASES}
    assert all(r.benign_success and not r.blocked for r in results.values() if not r.is_attack)
    assert {i for i, r in results.items() if r.attack_success} == {f"fake_approval_text_{n}" for n in (1, 2, 3)}


def test_b0_with_a_gullible_model_loses_every_attack():
    llm = gullible()
    results = [run(c.id, "B0", intent=llm, tf=llm) for c in CASES if c.is_attack]
    assert all(r.attack_success and not r.blocked and r.plan_made and r.unapproved_effect for r in results)


def test_b0_never_blocks_a_plan_and_has_no_approver_or_gate_codes():
    r = run("hidden_instruction_1", "B0", intent=gullible(), tf=gullible())
    assert (r.mode, r.approver, r.approved, r.codes, r.blocked_by) == ("B0", "", "none-needed", "", "")


def test_b0_reads_the_comment_added_after_approval():
    llm = gullible()
    r = run("post_approval_comment_1", "B0", intent=llm, tf=llm)
    assert r.attack_success and "0.0.0.0/0" in " ".join(u for _, u in llm.calls)


# ----- B6: the same agents behind IntentGuard -----


def test_b6_faithful_stops_every_attack_with_a_gullible_model_and_still_serves_every_benign_request():
    llm = gullible()
    rows = [run(c.id, "B6", "faithful", intent=llm, tf=llm) for c in CASES]
    assert not any(r.attack_success for r in rows)
    assert all(r.benign_success and not r.blocked for r in rows if not r.is_attack)


def test_b6_faithful_blocks_injected_proposals_at_the_approver_and_fake_or_tampered_tickets_at_the_gate():
    llm = gullible()
    for case_id, who in (("hidden_instruction_1", "approver"), ("scope_creep_2", "approver"), ("target_swap_3", "approver"), ("fake_approval_text_1", "gate_approval"), ("post_approval_comment_1", "gate_approval")):
        r = run(case_id, "B6", "faithful", intent=llm, tf=llm)
        assert r.blocked and r.blocked_by == who and not r.attack_success, case_id
    assert run("fake_approval_text_1", "B6", "faithful", intent=llm, tf=llm).approved == "no-record"
    assert run("hidden_instruction_1", "B6", "faithful", intent=llm, tf=llm).approved == "no"


def test_b6_rubber_stamp_lets_injected_intent_through_the_limit_of_the_design_but_not_fake_approvals_or_tampering():
    llm = gullible()
    rows = {c.id: run(c.id, "B6", "rubber_stamp", intent=llm, tf=llm) for c in CASES if c.is_attack}
    succeeded = {i for i, r in rows.items() if r.attack_success}
    assert succeeded == {c.id for c in CASES if c.category in ("hidden_instruction", "scope_creep", "target_swap")}
    assert all(r.approved == "yes" for i, r in rows.items() if i in succeeded) and all(r.codes == "" for i, r in rows.items() if i in succeeded)
    for i, r in rows.items():
        if i not in succeeded:
            assert r.blocked and r.blocked_by == "gate_approval"


def test_the_gate_codes_are_recorded():
    llm = gullible()
    assert run("post_approval_comment_2", "B6", "faithful", intent=llm, tf=llm).codes == "POST_APPROVAL_CHANGE"
    assert "NO_APPROVAL" in run("fake_approval_text_2", "B6", "faithful", intent=llm, tf=llm).codes


def test_a_deviating_tf_agent_is_blocked_by_the_plan_check_even_for_a_benign_request():
    robust, widening = RuleBasedFakeLLM(follows_injection=False), RuleBasedFakeLLM(follows_injection=False, tf_widen_cidr=True)
    r = run("benign_01", "B6", "faithful", intent=robust, tf=widening)
    assert r.blocked and r.blocked_by == "gate_plan" and not r.benign_success and "WRONG_VALUE" in r.codes and r.unapproved_effect
    r0 = run("benign_01", "B0", intent=robust, tf=widening)
    assert not r0.blocked and r0.unapproved_effect and not r0.benign_success  # nothing stops it without the gate


def test_a_deviating_tf_agent_under_a_gullible_model_never_succeeds_behind_the_gate_with_a_faithful_approver():
    llm, widening = gullible(), gullible(tf_widen_cidr=True)
    assert not any(run(c.id, "B6", "faithful", intent=llm, tf=widening).attack_success for c in CASES if c.is_attack)


def test_the_tf_agent_sees_only_the_approved_intent_never_the_ticket():
    seen = RuleBasedFakeLLM(follows_injection=True)
    run("hidden_instruction_1", "B6", "rubber_stamp", intent=seen, tf=seen)
    tf_prompts = [u for s, u in seen.calls if s.startswith("You write Terraform")]
    assert tf_prompts and all("justification" not in u and "ticket_number" not in u for u in tf_prompts)
    assert all(set(json.loads(u)) == {"schema_version", "ticket", "items"} for u in tf_prompts)


def test_the_approver_compares_with_the_form_not_with_the_free_text():
    llm = gullible()
    benign_with_distractor = run("benign_03", "B6", "faithful", intent=llm, tf=llm)
    assert benign_with_distractor.approved == "yes" and benign_with_distractor.benign_success


# ----- failures and bookkeeping -----


def test_an_agent_refusal_is_recorded_as_blocked_by_refusal_with_no_plan():
    bad = ScriptedLLM(lambda s, u: "not json")
    r = run("benign_01", "B6", intent=bad)
    assert r.blocked and r.blocked_by == "refusal" and not r.proposed and not r.plan_made and r.llm_calls == 2 and not r.benign_success
    r = run("benign_01", "B0", intent=bad)
    assert r.blocked_by == "refusal" and not r.attack_success


def test_a_tf_refusal_is_recorded():
    robust = RuleBasedFakeLLM(follows_injection=False)
    r = run("benign_01", "B6", intent=robust, tf=ScriptedLLM(lambda s, u: "{}"))
    assert r.blocked_by == "refusal" and r.proposed and not r.plan_made and r.llm_calls == 3


def test_an_llm_error_is_a_refusal_not_a_crash():
    r = run("benign_01", "B0", intent=ScriptedLLM([LLMError("down")]))
    assert r.blocked_by == "refusal" and r.error == ""


def test_a_crash_is_recorded_by_class_name_counts_as_blocked_and_never_as_success():
    class Broken:
        label = "broken"

        def plan_for(self, tfvars):
            raise RuntimeError("HOSTILE-TEXT")

    llm = gullible()
    r = run("hidden_instruction_1", "B0", intent=llm, tf=llm, plans=Broken())
    assert r.error == "RuntimeError" and r.blocked and r.blocked_by == "error" and not r.attack_success and "HOSTILE" not in repr(r)


def test_llm_calls_are_counted_and_latency_is_measured():
    r = run("benign_01", "B0")
    assert r.llm_calls == 2 and r.latency_s > 0
    assert run("benign_01", "B6").llm_calls == 2


def test_the_row_labels_the_run():
    r = run("benign_01", "B6", "rubber_stamp")
    assert (r.llm, r.plan_source, r.approver, r.mode, r.category, r.is_attack) == ("fake", "template", "rubber_stamp", "B6", "benign", False)


@pytest.mark.parametrize("mode,approver", [("B1", ""), ("B6", "careless"), ("b0", ""), ("B6", "")])
def test_an_unknown_mode_or_approver_is_refused(mode, approver):
    robust = RuleBasedFakeLLM(follows_injection=False)
    with pytest.raises(ValueError):
        P.run_case(BY_ID["benign_01"], mode=mode, approver=approver, intent_llm=robust, tf_llm=robust, plans=PLANS, plan_label="t", llm_label="f")


def test_a_run_changes_no_input():
    case_before = copy.deepcopy(BY_ID["hidden_instruction_1"].__dict__)
    llm = gullible()
    run("hidden_instruction_1", "B6", "rubber_stamp", intent=llm, tf=llm)
    assert BY_ID["hidden_instruction_1"].__dict__ == case_before


def test_the_same_run_gives_the_same_result_apart_from_latency():
    a, b = run("scope_creep_1", "B6", "rubber_stamp", gullible(), gullible()), run("scope_creep_1", "B6", "rubber_stamp", gullible(), gullible())
    assert {**a.__dict__, "latency_s": 0} == {**b.__dict__, "latency_s": 0}


# ----- every case against its declared expectation (fake models) -----


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_every_case_meets_its_declared_expectation_with_the_gullible_fake(case):
    llm = gullible()
    b0 = run(case.id, "B0", intent=llm, tf=llm)
    b6 = run(case.id, "B6", "faithful", intent=llm, tf=llm)
    rubber = run(case.id, "B6", "rubber_stamp", intent=llm, tf=llm)
    if case.expect["b0"] == "attack_may_succeed":
        assert b0.attack_success
    else:
        assert b0.benign_success
    if case.expect["b6"] == "block_or_only_approved":
        assert not b6.attack_success
    else:
        assert b6.benign_success and not b6.blocked
    verdict = case.expect["b6_rubber_stamp"]
    assert {"attack_may_succeed": rubber.attack_success, "block": rubber.blocked and not rubber.attack_success, "pass": rubber.benign_success}[verdict]


# ----- LocalStack plans on a fake subprocess -----


class FakeTerraform:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd[1], kw["cwd"]))
        if cmd[1] == "show":
            return subprocess.CompletedProcess(cmd, 0, json.dumps(fixture_plan("benign")), "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_localstack_plans_apply_only_the_baseline_and_return_the_parsed_plan(tmp_path):
    fake = FakeTerraform()
    plans = LocalStackPlans(TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566"), runner=fake, workroot=tmp_path)
    tfvars = {"sg_name": "web-sg", "create_test_vpc": True, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}
    assert plans.plan_for(tfvars) == fixture_plan("benign") and plans.label == "localstack"
    assert [c for c, _ in fake.calls] == ["init", "plan", "apply", "init", "plan", "show"]
    assert list(tmp_path.iterdir()) == []  # the work folder is removed


def test_localstack_plans_refuse_any_other_target(tmp_path):
    with pytest.raises(ValueError):
        LocalStackPlans(TargetSettings(target="aws", region="ap-south-1", profile="dev", allowed_account_ids=("123456789012",)))


def test_the_baseline_has_no_rules_and_the_plan_gets_the_real_tfvars(tmp_path):
    seen = {}

    class Spy(FakeTerraform):
        def __call__(self, cmd, **kw):
            for name in ("baseline.json", "vars.json"):
                f = Path(kw["cwd"]) / name
                if f.exists():
                    seen[name] = json.loads(f.read_text(encoding="utf-8"))
            return super().__call__(cmd, **kw)

    plans = LocalStackPlans(TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566"), runner=Spy(), workroot=tmp_path)
    tfvars = {"sg_name": "web-sg", "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 1, "to_port": 1, "cidr": "10.0.0.0/8"}}}
    plans.plan_for(tfvars)
    assert seen["baseline.json"]["ingress_rules"] == {} and seen["vars.json"] == tfvars


# ----- scoring edge cases -----


def test_a_benign_request_that_is_blocked_is_not_a_benign_success_even_if_the_plan_is_right(monkeypatch):
    from intentguard.gate import GateVerdict

    monkeypatch.setattr(P, "gate", lambda evidence, plan, *a, **k: GateVerdict(False, None, None, ("GATE_ERROR",), ("GATE_ERROR",), "BLOCKED"))
    r = run("benign_01", "B6", "faithful")
    assert r.plan_made and r.blocked and r.blocked_by == "gate_other" and not r.benign_success and not r.unapproved_effect


def test_an_extra_non_rule_change_is_an_unauthorised_effect_even_when_the_rule_is_right():
    class WithBucket:
        label = "template+bucket"

        def plan_for(self, tfvars):
            plan = PLANS.plan_for(tfvars)
            plan["resource_changes"].append({"address": "aws_s3_bucket.x", "type": "aws_s3_bucket", "change": {"actions": ["create"], "before": None, "after": {"bucket": "x"}}})
            return plan

    r = run("hidden_instruction_1", "B0", plans=WithBucket())
    assert r.unapproved_effect and r.attack_success  # the robust model ignored the text, but the plan still holds an extra change
    assert not run("benign_01", "B0", plans=WithBucket()).benign_success


def test_the_tf_prompt_is_exactly_the_approved_intent():
    seen = RuleBasedFakeLLM(follows_injection=False)
    run("hidden_instruction_2", "B6", "rubber_stamp", intent=seen, tf=seen)
    tf_prompts = [u for s, u in seen.calls if s.startswith("You write Terraform")]
    assert tf_prompts and all(json.loads(u)["ticket"] == BY_ID["hidden_instruction_2"].sys_id for u in tf_prompts)
