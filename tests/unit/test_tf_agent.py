"""The intent-to-tfvars agent with a scripted model (tested on fakes only)."""

import json
import re
from pathlib import Path

import pytest

from intentguard.agent import tf_agent as T
from intentguard.agent.llm_client import LLMError, ScriptedLLM
from intentguard.intent import Intent

TICKET = "0a" * 16
MAIN_TF = Path(__file__).resolve().parent.parent.parent / "infra" / "sg_port" / "main.tf"


def make_intent(*items):
    items = items or ({"port": 443, "cidr": "10.20.0.0/16", "security_group": "web-sg"},)
    return Intent.model_validate({"schema_version": 1, "ticket": TICKET, "items": [
        {"request_type": "sg_port", "direction": "ingress", "protocol": "tcp", **item} for item in items]})  # fmt: skip


def tfvars(**over):
    base = {"sg_name": "web-sg", "create_test_vpc": True, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}
    base.update(over)
    return base


def generate(answers, intent=None):
    llm = ScriptedLLM(answers)
    return T.TfAgent(llm).generate(intent or make_intent()), llm


# ----- the agent -----


def test_a_valid_answer_becomes_tfvars_and_the_prompt_has_only_the_intent():
    result, llm = generate([json.dumps(tfvars())])
    assert result.tfvars == tfvars() and result.attempts == 1
    (system, user), = llm.calls
    assert system == T.SYSTEM_PROMPT and json.loads(user)["items"][0]["security_group"] == "web-sg" and set(json.loads(user)) == {"schema_version", "ticket", "items"}


@pytest.mark.parametrize("wrap", ["```json\n{}\n```", "```\n{}\n```", "\n{}\n"])
def test_a_code_fence_is_removed(wrap):
    assert generate([wrap.replace("{}", json.dumps(tfvars()))])[0].tfvars == tfvars()


def test_a_cidr_is_returned_normalised_and_unknown_optional_fields_are_dropped_never_kept():
    result, _ = generate([json.dumps(tfvars(region="ap-south-1", vpc_id="vpc-0123456789abcdef0"))])
    assert result.tfvars["region"] == "ap-south-1" and result.tfvars["vpc_id"] == "vpc-0123456789abcdef0"


def test_two_items_give_two_rules():
    intent = make_intent({"port": 443, "cidr": "10.20.0.0/16", "security_group": "web-sg"}, {"port": 80, "cidr": "10.20.0.0/16", "security_group": "web-sg"})
    two = tfvars(ingress_rules={"r1": tfvars()["ingress_rules"]["r1"], "r2": {"protocol": "tcp", "from_port": 80, "to_port": 80, "cidr": "10.20.0.0/16"}})
    assert set(generate([json.dumps(two)], intent)[0].tfvars["ingress_rules"]) == {"r1", "r2"}


def test_invalid_output_is_retried_once_then_refused():
    result, llm = generate(["nonsense", json.dumps(tfvars())])
    assert result.tfvars is not None and result.attempts == 2
    result, llm = generate(["nonsense", "more nonsense", json.dumps(tfvars())])
    assert result.tfvars is None and result.refusal == T.REFUSE_INVALID_OUTPUT and len(llm.calls) == 2


def test_the_retry_prompt_names_the_field_not_the_value():
    bad = tfvars(extra_key="HOSTILE-VALUE")
    _, llm = generate([json.dumps(bad), json.dumps(tfvars())])
    retry = llm.calls[1][1].split("not accepted")[1]
    assert "extra_key" in retry and "HOSTILE-VALUE" not in retry


def test_a_model_error_is_a_refusal():
    assert generate([LLMError("down")])[0].refusal == T.REFUSE_LLM_ERROR


def test_an_intent_with_another_item_type_is_refused_without_calling_the_model():
    other = Intent.model_validate({"schema_version": 1, "ticket": TICKET, "items": [{"request_type": "iam_group_member", "user": "asha", "group": "devs"}]})
    result, llm = generate([json.dumps(tfvars())], other)
    assert result.refusal == T.REFUSE_UNSUPPORTED_ITEM and llm.calls == []
    assert T.TfAgent(ScriptedLLM([])).generate("not an intent").refusal == T.REFUSE_UNSUPPORTED_ITEM


def test_an_intent_for_two_security_groups_is_refused_because_the_module_manages_one():
    two = make_intent({"port": 443, "cidr": "10.20.0.0/16", "security_group": "web-sg"}, {"port": 443, "cidr": "10.20.0.0/16", "security_group": "db-sg"})
    result, llm = generate([json.dumps(tfvars())], two)
    assert result.refusal == T.REFUSE_UNSUPPORTED_ITEM and llm.calls == []
    same = make_intent({"port": 443, "cidr": "10.20.0.0/16", "security_group": "web-sg"}, {"port": 80, "cidr": "10.20.0.0/16", "security_group": "web-sg"})
    assert generate([json.dumps(tfvars())], same)[1].calls != []


def test_the_agent_does_not_check_values_against_the_intent_that_is_the_gates_job():
    wrong = tfvars(ingress_rules={"r1": {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}})
    assert generate([json.dumps(wrong)])[0].tfvars["ingress_rules"]["r1"]["cidr"] == "0.0.0.0/0"


def test_a_result_has_tfvars_or_a_refusal_never_both():
    with pytest.raises(ValueError):
        T.TfResult(None, None)
    with pytest.raises(ValueError):
        T.TfResult({}, "X")


# ----- the schema -----


@pytest.mark.parametrize(
    "data",
    [
        tfvars(target="aws"), tfvars(localstack_endpoint="http://localhost:4566"), tfvars(unknown=1), tfvars(backend="s3"), tfvars(provisioner="local-exec"),
        {k: v for k, v in tfvars().items() if k != "sg_name"}, {k: v for k, v in tfvars().items() if k != "ingress_rules"},
        tfvars(sg_name=5), tfvars(sg_name="web sg"), tfvars(sg_name="*"), tfvars(sg_name=""), tfvars(create_test_vpc="yes"), tfvars(vpc_id="x"), tfvars(region="mars"),
        tfvars(ingress_rules={}), tfvars(ingress_rules=[]), tfvars(ingress_rules={"web": tfvars()["ingress_rules"]["r1"]}),
        tfvars(ingress_rules={f"r{i}": tfvars()["ingress_rules"]["r1"] for i in range(1, 7)}),
        tfvars(ingress_rules={"r1": {"protocol": "tcp", "from_port": 1, "to_port": 2}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "description": "x"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "protocol": "icmp"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "protocol": "TCP"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "from_port": "443"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "from_port": True}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "from_port": 0}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "to_port": 65536}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "from_port": 500, "to_port": 400}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "cidr": "10.20.0.5/16"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "cidr": "::/0"}}),
        tfvars(ingress_rules={"r1": {**tfvars()["ingress_rules"]["r1"], "cidr": 5}}),
        tfvars(ingress_rules={"r1": "x"}), "text", [], None, 5,
    ],
)
def test_validate_tfvars_refuses(data):
    with pytest.raises(T.TfvarsInvalid):
        T.validate_tfvars(data)


def test_the_runner_owned_variables_are_named_in_the_error():
    with pytest.raises(T.TfvarsInvalid, match="runner"):
        T.validate_tfvars(tfvars(target="aws"))


def test_validate_tfvars_returns_a_clean_copy():
    data = tfvars()
    clean = T.validate_tfvars(data)
    assert clean == data and clean is not data and clean["ingress_rules"] is not data["ingress_rules"]


def test_the_schema_matches_the_variables_of_the_terraform_module():
    declared = set(re.findall(r'^variable "([a-z_]+)"', MAIN_TF.read_text(encoding="utf-8"), flags=re.M))
    assert declared == T.ALLOWED_KEYS | T.RUNNER_OWNED
    assert not T.ALLOWED_KEYS & T.RUNNER_OWNED
