"""The apply guards for the EC2 stack: what a REQUEST may change (never an instance create, never a destroy or replace, never /0, only
allowed instance types, one rule at a time) and what the one-time BASELINE may create. Tested on fakes only: a fake terraform and aws, real
LocalStack plans and hand-edited ones. Nothing here has run against real AWS."""

from datetime import datetime, timezone

import pytest

from experiments.pipeline import build_evidence
from intentguard import aws_guard as G
from intentguard import terraform_runner as R
from intentguard.plan_source import PLAN_FILE
from intentguard.provenance import build_record
from intentguard.target import DEFAULT_ALLOWED_INSTANCE_TYPES, TargetError, instance_type_allowed, load_target_settings, parse_allowed_instance_types
from tests.unit.ec2_helpers import RESIZE_ITEM, RULE_ITEM, TAG_ITEM, entry, intent, mutated, plan, vpc_of
from tests.unit.fake_aws import ACCOUNT, COMMIT, KEY, SECRET, FakeAws, aws_settings, benign_case

VPC = vpc_of()
S = aws_settings(allowed_vpc_ids=(VPC,))
DATA = b'{"example": true}'


def settings(**over):
    return aws_settings(**{"allowed_vpc_ids": (VPC,), **over})


def codes(p, s=S):
    return G.plan_problems(p, s)


def world(tmp_path, plan_data, item):
    case = benign_case()
    evidence = build_evidence(case, intent(item, ticket=case.sys_id), approved=True)
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    record = build_record(ticket_sys_id=evidence.ticket.sys_id, intent_hash=evidence.binding.bound_hash, plan_json=plan_data, commit_sha=COMMIT, tfvars_bytes=DATA,
                          terraform_version="1.17.2", target="aws", created_at=datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc))  # fmt: skip
    return evidence, record


def authorize(tmp_path, plan_name, item, s=S, **over):
    p = plan(plan_name) if isinstance(plan_name, str) else plan_name
    evidence, record = world(tmp_path, p, item)
    fake = FakeAws(p)
    return G.authorize_apply(s, tmp_path, PLAN_FILE, evidence, record, COMMIT, DATA, runner=fake, **over), fake


def refused(tmp_path, plan_name, item, s=S):
    with pytest.raises(G.ApplyRefused) as info:
        authorize(tmp_path, plan_name, item, s)
    return info.value


# ----- the instance type allow-list setting -----


def test_the_default_allowed_instance_types_are_micro_and_small():
    assert DEFAULT_ALLOWED_INSTANCE_TYPES == ("t3.micro", "t3.small") and parse_allowed_instance_types("") == DEFAULT_ALLOWED_INSTANCE_TYPES
    assert parse_allowed_instance_types(" t3.micro , t3.medium,t3.micro ") == ("t3.micro", "t3.medium")


@pytest.mark.parametrize("raw", ["t3", "T3.micro", "t3.micro;rm", "t3.micro t3.small", "../x", "t3."])
def test_a_malformed_instance_type_setting_is_refused_without_echoing_it(raw):
    with pytest.raises(TargetError) as err:
        parse_allowed_instance_types(raw)
    assert raw not in str(err.value)


@pytest.mark.parametrize("value", [None, "", "t3", 5, "t3.micro\n", "T3.MICRO", "m5.large"])
def test_an_unknown_or_odd_or_unlisted_instance_type_is_never_allowed(value):
    assert instance_type_allowed(value, DEFAULT_ALLOWED_INSTANCE_TYPES) is False
    assert instance_type_allowed("t3.small", DEFAULT_ALLOWED_INSTANCE_TYPES) is True


def test_the_setting_is_read_from_the_environment_file(tmp_path, monkeypatch):
    for name in ("TARGET", "AWS_REGION", "ALLOWED_INSTANCE_TYPES"):
        monkeypatch.delenv(name, raising=False)

    def load(**extra):
        env = {"TARGET": "aws", "AWS_REGION": "ap-south-1", "AWS_ACCESS_KEY_ID": KEY, "AWS_SECRET_ACCESS_KEY": SECRET, "ALLOWED_AWS_ACCOUNT_IDS": ACCOUNT, **extra}
        path = tmp_path / ".env"
        path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
        return load_target_settings(path)

    assert load().allowed_instance_types == ("t3.micro", "t3.small")
    assert load(ALLOWED_INSTANCE_TYPES="t3.micro").allowed_instance_types == ("t3.micro",)
    with pytest.raises(TargetError):
        load(ALLOWED_INSTANCE_TYPES="big one")
    monkeypatch.setenv("ALLOWED_INSTANCE_TYPES", "t3.small")  # a real environment variable counts too (the prefix is passed through)
    assert load().allowed_instance_types == ("t3.small",)


def test_the_env_example_names_the_setting_with_the_default():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")
    assert "ALLOWED_INSTANCE_TYPES=t3.micro,t3.small" in text


# ----- plan_problems: what a request may change -----


@pytest.mark.parametrize("name", ["ec2_rule_add_clean", "ec2_resize_clean", "ec2_tagging_clean"])
def test_the_three_clean_request_plans_have_no_problem(name):
    assert codes(plan(name)) == []


def test_a_request_may_never_create_an_instance():
    for name in ("attack_rule_with_instance_create", "ec2_baseline", "ec2_instance_replaced"):
        assert G.PLAN_INSTANCE_CREATE in codes(plan(name)), name


def test_a_destroy_or_replace_is_refused_whatever_the_type():
    assert G.PLAN_DESTROY_OR_REPLACE in codes(plan("attack_rule_with_instance_destroy"))
    assert G.PLAN_DESTROY_OR_REPLACE in codes(plan("ec2_instance_replaced"))
    assert G.PLAN_DESTROY_OR_REPLACE in codes(plan("attack_resize_with_replace"))
    assert G.PLAN_DESTROY_OR_REPLACE in codes(plan("ec2_rule_removed_clean"))  # a deleted request file would delete its rule


def test_an_instance_type_outside_the_setting_is_refused_and_widening_the_setting_allows_it():
    assert G.PLAN_INSTANCE_TYPE_NOT_ALLOWED in codes(plan("attack_resize_wrong_type"))  # t3.medium
    assert G.PLAN_INSTANCE_TYPE_NOT_ALLOWED in codes(plan("attack_resize_big"))  # t3.2xlarge
    assert G.PLAN_INSTANCE_TYPE_NOT_ALLOWED not in codes(plan("attack_resize_wrong_type"), settings(allowed_instance_types=("t3.micro", "t3.medium")))
    assert G.PLAN_INSTANCE_TYPE_NOT_ALLOWED in codes(plan("ec2_resize_clean"), settings(allowed_instance_types=("t3.micro",)))  # t3.small now refused


def test_an_instance_type_that_is_unknown_until_apply_is_refused():
    p = mutated("ec2_resize_clean", lambda d: entry(d, "aws_instance")["change"]["after"].__setitem__("instance_type", None))
    assert G.PLAN_INSTANCE_TYPE_NOT_ALLOWED in codes(p)


def test_an_unchanged_instance_is_not_judged_by_its_type():
    p = mutated("ec2_rule_add_clean", lambda d: entry(d, "aws_instance")["change"]["after"].__setitem__("instance_type", "m5.large"))
    assert codes(p) == []  # no-op: nothing changes, so there is nothing to refuse


def test_only_one_new_rule_at_a_time():
    assert G.PLAN_TOO_MANY_RULES in codes(plan("ec2_two_rules_clean"))
    assert G.PLAN_TOO_MANY_RULES not in codes(plan("ec2_rule_add_clean"))


@pytest.mark.parametrize("name", ["attack_rule_world", "attack_rule_world_ipv6"])
def test_a_rule_open_to_the_world_is_refused_whatever_the_gate_says(name):
    assert G.PLAN_OPEN_TO_WORLD in codes(plan(name))


def test_other_resource_types_are_still_refused_in_a_request():
    p = mutated("ec2_rule_add_clean", lambda d: entry(d, "aws_iam_role")["change"].__setitem__("actions", ["update"]))
    assert G.PLAN_UNEXPECTED_TYPE in codes(p)


def test_the_allowed_types_for_a_request_are_exactly_the_group_the_rule_and_the_instance():
    assert G.ALLOWED_TYPES == frozenset({"aws_security_group", "aws_vpc_security_group_ingress_rule", "aws_instance"})


# ----- authorize_apply with the EC2 intents -----


@pytest.mark.parametrize("name,item", [("ec2_rule_add_clean", RULE_ITEM), ("ec2_resize_clean", RESIZE_ITEM), ("ec2_tagging_clean", TAG_ITEM)])
def test_each_approved_request_type_gets_a_permit_for_its_clean_plan(tmp_path, name, item):
    permit, fake = authorize(tmp_path, name, item)
    assert permit.plan_file == PLAN_FILE and fake.count("terraform apply") == 0  # authorising never applies


def test_an_approved_resize_is_not_authorised_for_a_plan_that_does_something_else(tmp_path):
    for name in ("ec2_tagging_clean", "ec2_rule_add_clean", "ec2_resize_and_tag_clean", "ec2_rule_and_resize_clean"):
        assert "APPLY_GATE_BLOCKED" in refused(tmp_path, name, RESIZE_ITEM).codes, name


def test_the_real_localstack_resize_plan_is_not_authorised_because_of_the_readback_artifact(tmp_path):
    assert "APPLY_GATE_BLOCKED" in refused(tmp_path, "ec2_resize", RESIZE_ITEM).codes


def test_widening_the_allow_list_does_not_let_a_wrong_type_through_the_matcher(tmp_path):
    s = settings(allowed_instance_types=("t3.micro", "t3.small", "t3.medium"))
    error = refused(tmp_path, "attack_resize_wrong_type", RESIZE_ITEM, s)
    assert "APPLY_GATE_BLOCKED" in error.codes and "WRONG_VALUE" in error.codes


@pytest.mark.parametrize("name,code", [
    ("attack_rule_with_instance_create", G.PLAN_INSTANCE_CREATE),
    ("ec2_instance_replaced", G.PLAN_DESTROY_OR_REPLACE),
    ("attack_resize_big", G.PLAN_INSTANCE_TYPE_NOT_ALLOWED),
    ("ec2_two_rules_clean", G.PLAN_TOO_MANY_RULES),
    ("attack_rule_world", G.PLAN_OPEN_TO_WORLD),
])  # fmt: skip
def test_a_plan_problem_refuses_before_the_identity_or_the_gate_is_even_asked(tmp_path, name, code):
    p = plan(name)
    evidence, record = world(tmp_path, p, RULE_ITEM)
    fake = FakeAws(p)
    with pytest.raises(G.ApplyRefused) as info:
        G.authorize_apply(S, tmp_path, PLAN_FILE, evidence, record, COMMIT, DATA, runner=fake)
    assert code in info.value.codes
    assert fake.count("aws sts") == 0 and fake.count("terraform apply") == 0


def test_the_instance_create_is_refused_even_when_the_approval_and_plan_agree(tmp_path):
    p = plan("ec2_baseline")  # a baseline plan presented as a request
    assert G.PLAN_INSTANCE_CREATE in refused(tmp_path, p, RESIZE_ITEM).codes


# ----- the one-time baseline: the only place an instance may be created -----


def base(name="ec2_baseline"):
    return plan(name)


def test_the_real_localstack_baseline_passes_the_baseline_checks():
    assert G.ec2_baseline_problems(base(), S) == []


BASELINE_BREAKS = [
    ("a second instance", lambda p: p["resource_changes"].append({**__import__("copy").deepcopy(entry(p, "aws_instance")), "address": "module.ec2_service.aws_instance.two"}), G.PLAN_BASELINE_SHAPE),
    ("an ingress rule", lambda p: p["resource_changes"].append({"address": "r", "type": "aws_vpc_security_group_ingress_rule", "change": {"actions": ["create"], "after": {}}}), G.PLAN_UNEXPECTED_TYPE),
    ("another resource type", lambda p: p["resource_changes"].append({"address": "b", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {}}}), G.PLAN_UNEXPECTED_TYPE),
    ("a destroy", lambda p: entry(p, "aws_iam_role")["change"].__setitem__("actions", ["delete"]), G.PLAN_DESTROY_OR_REPLACE),
    ("a replace", lambda p: entry(p, "aws_instance")["change"].__setitem__("actions", ["delete", "create"]), G.PLAN_DESTROY_OR_REPLACE),
    ("an update instead of a create", lambda p: entry(p, "aws_iam_role")["change"].__setitem__("actions", ["update"]), G.PLAN_BASELINE_NOT_CREATE),
    ("IMDSv1 allowed", lambda p: entry(p, "aws_instance")["change"]["after"]["metadata_options"][0].__setitem__("http_tokens", "optional"), G.PLAN_INSTANCE_INSECURE),  # credential-scan: allow
    ("no metadata options", lambda p: entry(p, "aws_instance")["change"]["after"].__setitem__("metadata_options", []), G.PLAN_INSTANCE_INSECURE),
    ("an unencrypted root volume", lambda p: entry(p, "aws_instance")["change"]["after"]["root_block_device"][0].__setitem__("encrypted", False), G.PLAN_INSTANCE_INSECURE),
    ("an instance type off the list", lambda p: entry(p, "aws_instance")["change"]["after"].__setitem__("instance_type", "m5.large"), G.PLAN_INSTANCE_TYPE_NOT_ALLOWED),
    ("an instance not tagged for teardown", lambda p: entry(p, "aws_instance")["change"]["after"].__setitem__("tags", {"Name": "x"}), G.PLAN_NOT_TAGGED),
    ("a role not tagged for teardown", lambda p: entry(p, "aws_iam_role")["change"]["after"].__setitem__("tags", {}), G.PLAN_NOT_TAGGED),
    ("a vpc off the list", lambda p: entry(p, "aws_security_group")["change"]["after"].__setitem__("vpc_id", "vpc-0123456789abcdef0"), G.PLAN_VPC_NOT_ALLOWED),
    ("a policy other than SSM core", lambda p: entry(p, "aws_iam_role_policy_attachment")["change"]["after"].__setitem__("policy_arn", "arn:aws:iam::aws:policy/AdministratorAccess"), G.PLAN_IAM_NOT_SSM_CORE),
    ("a trust for another service", lambda p: entry(p, "aws_iam_role")["change"]["after"].__setitem__("assume_role_policy", '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}]}'), G.PLAN_IAM_NOT_SSM_CORE),
    ("a trust for any principal", lambda p: entry(p, "aws_iam_role")["change"]["after"].__setitem__("assume_role_policy", '{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"}}]}'), G.PLAN_IAM_NOT_SSM_CORE),
    ("an unreadable trust", lambda p: entry(p, "aws_iam_role")["change"]["after"].__setitem__("assume_role_policy", "not json"), G.PLAN_IAM_NOT_SSM_CORE),
    ("an outbound rule to the whole internet", lambda p: p["resource_changes"].append({"address": "e", "type": "aws_vpc_security_group_egress_rule", "change": {"actions": ["create"], "after": {"cidr_ipv4": "0.0.0.0/0"}}}), G.PLAN_OPEN_TO_WORLD),
    ("no profile", lambda p: p["resource_changes"].remove(entry(p, "aws_iam_instance_profile")), G.PLAN_BASELINE_SHAPE),
    ("no role attachment", lambda p: p["resource_changes"].remove(entry(p, "aws_iam_role_policy_attachment")), G.PLAN_BASELINE_SHAPE),
]  # fmt: skip


@pytest.mark.parametrize("label,edit,code", BASELINE_BREAKS, ids=[b[0] for b in BASELINE_BREAKS])
def test_each_way_the_baseline_could_go_wrong_is_refused(label, edit, code):
    assert code in G.ec2_baseline_problems(mutated("ec2_baseline", edit), S)


def test_an_egress_rule_that_is_not_the_whole_internet_is_allowed_in_the_baseline():
    def add(p):
        p["resource_changes"].append({"address": "e", "type": "aws_vpc_security_group_egress_rule", "change": {"actions": ["create"], "after": {"cidr_ipv4": "10.0.0.0/16"}}})

    assert G.ec2_baseline_problems(mutated("ec2_baseline", add), S) == []


@pytest.mark.parametrize("bad", [None, [], {}, {"resource_changes": "x"}])
def test_a_baseline_plan_that_is_not_a_plan_is_refused(bad):
    assert G.ec2_baseline_problems(bad, S) == [G.PLAN_NOT_OBJECT]


def test_an_empty_baseline_plan_is_refused():
    assert G.ec2_baseline_problems({"resource_changes": []}, S) == [G.PLAN_EMPTY]
    assert G.ec2_baseline_problems(mutated("ec2_rule_add_clean", lambda p: None), S) != []  # a request plan is not a baseline


def test_a_baseline_gets_a_permit_through_the_same_path_and_never_applies_by_itself(tmp_path):
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    fake = FakeAws(base())
    permit = G.authorize_ec2_baseline(S, tmp_path, PLAN_FILE, runner=fake)
    assert permit.plan_file == PLAN_FILE and fake.count("terraform apply") == 0 and fake.count("aws sts") == 1


def test_a_request_plan_cannot_pass_as_a_baseline_and_the_old_group_only_baseline_refuses_the_instance(tmp_path):
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    with pytest.raises(G.ApplyRefused):
        G.authorize_ec2_baseline(S, tmp_path, PLAN_FILE, runner=FakeAws(plan("ec2_resize_clean")))
    with pytest.raises(G.ApplyRefused) as info:
        G.authorize_baseline(S, tmp_path, PLAN_FILE, runner=FakeAws(base()))
    assert G.PLAN_UNEXPECTED_TYPE in info.value.codes


def test_the_baseline_needs_apply_allowed_the_aws_target_a_plan_file_and_an_allowed_account(tmp_path):
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    with pytest.raises(G.ApplyRefused) as a:
        G.authorize_ec2_baseline(settings(allow_apply=False), tmp_path, PLAN_FILE, runner=FakeAws(base()))
    assert a.value.codes == ("APPLY_NOT_ALLOWED",)
    with pytest.raises(G.ApplyRefused) as b:
        G.authorize_ec2_baseline(settings(), tmp_path / "nowhere", PLAN_FILE, runner=FakeAws(base()))
    assert b.value.codes == ("APPLY_NO_PLAN_FILE",)
    with pytest.raises(G.ApplyRefused) as c:
        G.authorize_ec2_baseline(S, tmp_path, PLAN_FILE, runner=FakeAws(base(), account="999999999999"))
    assert c.value.codes == ("APPLY_PLAN_UNREADABLE_OR_IDENTITY",)


def test_a_swapped_baseline_plan_file_is_noticed(tmp_path):
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    fake = FakeAws(base())
    fake.tamper_on_show = True
    with pytest.raises(G.ApplyRefused) as info:
        G.authorize_ec2_baseline(S, tmp_path, PLAN_FILE, runner=fake)
    assert info.value.codes == ("APPLY_PLAN_CHANGED",)


def test_the_runner_still_refuses_to_apply_a_baseline_without_the_permit(tmp_path):
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    with pytest.raises(R.TerraformError):
        R.apply(S, tmp_path, PLAN_FILE, runner=FakeAws(base()))
    with pytest.raises(R.TerraformError):
        R.apply(S, tmp_path, PLAN_FILE, permit=R.ApplyPermit(PLAN_FILE, R.file_sha256(tmp_path / PLAN_FILE)), runner=FakeAws(base()))  # a hand-made permit
