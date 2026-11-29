"""The real-AWS guards, tested on fakes only (fake terraform and aws, fake plans). Nothing here touches AWS."""

import copy
import json

import pytest

from intentguard import aws_guard as G
from intentguard import terraform_runner as R
from intentguard.plan_source import PLAN_FILE, produce_plan
from intentguard.target import TargetError, load_target_settings, require_allowed_vpc, vpc_allowed
from tests.unit.fake_aws import ACCOUNT, COMMIT, KEY, OTHER_VPC, SECRET, TOKEN, VPC, FakeAws, aws_settings, good_case, plan_for

S = aws_settings()


@pytest.fixture
def world(tmp_path):
    case, tf, evidence, plan, data, record = good_case(tmp_path)
    (tmp_path / PLAN_FILE).write_bytes(b"planbytes")
    return tmp_path, evidence, plan, data, record


def authorize(world, plan=None, **over):
    tmp, evidence, good_plan, data, record = world
    fake = over.pop("fake", None) or FakeAws(plan if plan is not None else good_plan)
    args = dict(settings=S, workdir=tmp, plan_file=PLAN_FILE, evidence=evidence, provenance=record, commit_sha=COMMIT, tfvars_bytes=data)
    args.update(over)
    return G.authorize_apply(runner=fake, **args), fake


def refused(world, **over):
    with pytest.raises(G.ApplyRefused) as info:
        authorize(world, **over)
    return info.value


# ----- settings: region and vpc -----


def write_env(tmp_path, **extra):
    env = {"TARGET": "aws", "AWS_REGION": "ap-south-1", "AWS_ACCESS_KEY_ID": KEY, "AWS_SECRET_ACCESS_KEY": SECRET, "ALLOWED_AWS_ACCOUNT_IDS": ACCOUNT, **extra}
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return path


@pytest.mark.parametrize("region", ["mars-north-1", "us-east", "AP-SOUTH-1", "us-east-1 "])
def test_an_unknown_region_is_refused(tmp_path, monkeypatch, region):
    for name in ("AWS_REGION", "TARGET"):
        monkeypatch.delenv(name, raising=False)
    path = write_env(tmp_path, AWS_REGION=region)
    if region.strip() == "us-east-1":  # surrounding spaces are stripped by the reader: this one is fine
        assert load_target_settings(path).region == "us-east-1"
        return
    with pytest.raises(TargetError) as err:
        load_target_settings(path)
    assert region not in str(err.value)


def test_the_vpc_allow_list_is_read_checked_for_form_and_required_at_use(tmp_path, monkeypatch):
    monkeypatch.delenv("ALLOWED_VPC_IDS", raising=False)
    assert load_target_settings(write_env(tmp_path)).allowed_vpc_ids == ()
    got = load_target_settings(write_env(tmp_path, ALLOWED_VPC_IDS=f"{VPC}, {OTHER_VPC}"))
    assert got.allowed_vpc_ids == (VPC, OTHER_VPC)
    with pytest.raises(TargetError) as err:
        load_target_settings(write_env(tmp_path, ALLOWED_VPC_IDS="vpc-nothex"))
    assert "vpc-nothex" not in str(err.value)
    with pytest.raises(TargetError):
        require_allowed_vpc(got.__class__(**{**got.__dict__, "allowed_vpc_ids": ()}), VPC)  # empty list refuses everything
    require_allowed_vpc(got, VPC)
    with pytest.raises(TargetError):
        require_allowed_vpc(got, "vpc-00000000")


@pytest.mark.parametrize("value", [None, "", "vpc-", 5, "VPC-0123abcd", "vpc-0123abcd\n"])
def test_a_missing_or_odd_vpc_id_is_never_allowed(value):
    assert vpc_allowed(value, (VPC,)) is False


# ----- the pure plan check -----


def codes(plan, settings=S):
    return G.plan_problems(plan, settings)


def test_the_good_plan_has_no_problem(world):
    assert codes(world[2]) == []


def mutated(world, fn):
    plan = copy.deepcopy(world[2])
    fn(plan)
    return plan


def rule(plan):
    return next(c for c in plan["resource_changes"] if c["type"] == "aws_vpc_security_group_ingress_rule")


@pytest.mark.parametrize("actions", [["delete"], ["delete", "create"], ["create", "delete"]])
def test_a_destroy_or_replace_is_refused(world, actions):
    plan = mutated(world, lambda p: rule(p)["change"].__setitem__("actions", actions))
    assert G.PLAN_DESTROY_OR_REPLACE in codes(plan)


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0", "0.0.0.0/00", "0:0:0:0:0:0:0:0/0", " 0.0.0.0/0 "])
def test_a_rule_open_to_the_world_is_refused_whatever_the_gate_says(world, cidr):
    plan = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("cidr_ipv4", cidr))
    assert G.PLAN_OPEN_TO_WORLD in codes(plan)


def test_an_ipv6_world_range_in_another_field_or_a_nested_block_is_refused(world):
    plan = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("cidr_ipv6", "::/0"))
    assert G.PLAN_OPEN_TO_WORLD in codes(plan)
    nested = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("ingress", [{"cidr_blocks": ["10.0.0.0/8", "0.0.0.0/0"]}]))
    assert G.PLAN_OPEN_TO_WORLD in codes(nested)


def test_a_narrow_network_is_not_flagged(world):
    plan = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("cidr_ipv4", "10.0.0.0/8"))
    assert G.PLAN_OPEN_TO_WORLD not in codes(plan)


def test_an_unexpected_resource_type_is_refused(world):
    def add(plan):
        extra = copy.deepcopy(rule(plan))
        extra["type"], extra["address"] = "aws_s3_bucket", "aws_s3_bucket.x"
        plan["resource_changes"].append(extra)

    assert G.PLAN_UNEXPECTED_TYPE in codes(mutated(world, add))


def test_a_vpc_not_on_the_list_or_unknown_at_plan_time_is_refused(world):
    def sg(plan, **after):
        entry = next(c for c in plan["resource_changes"] if c["type"] == "aws_security_group")
        entry["change"]["actions"] = ["create"]
        entry["change"]["after"].update(after)

    assert codes(mutated(world, lambda p: sg(p, vpc_id=VPC))) == []
    assert G.PLAN_VPC_NOT_ALLOWED in codes(mutated(world, lambda p: sg(p, vpc_id=OTHER_VPC)))
    assert G.PLAN_VPC_NOT_ALLOWED in codes(mutated(world, lambda p: sg(p, vpc_id=None)))


def test_an_empty_or_malformed_plan_is_refused(world):
    assert codes({"resource_changes": []}) == [G.PLAN_EMPTY]
    assert codes("x") == [G.PLAN_NOT_OBJECT] and codes({}) == [G.PLAN_NOT_OBJECT]
    assert codes({"resource_changes": [5]}) and codes({"resource_changes": [{"change": {}}]})


# ----- authorize_apply -----


def test_every_guard_passing_gives_a_permit_for_exactly_the_saved_plan_file(world):
    permit, fake = authorize(world)
    assert permit.plan_file == PLAN_FILE and permit.plan_sha256 == R.file_sha256(world[0] / PLAN_FILE)
    assert fake.count("terraform apply") == 0  # authorising never applies


def test_an_attack_case_is_never_authorised(world):
    fake = FakeAws(world[2])
    assert refused(world, is_attack=True, fake=fake).codes == ("APPLY_ATTACK_CASE",) and fake.calls == []


def test_apply_needs_allow_apply_exactly_true_and_target_aws(world):
    for settings, code in ((aws_settings(allow_apply=False), "APPLY_NOT_ALLOWED"), (aws_settings(target="localstack", endpoint="http://localhost:4566"), "APPLY_NOT_AWS")):
        fake = FakeAws(world[2])
        assert refused(world, settings=settings, fake=fake).codes == (code,) and fake.calls == []


def test_a_missing_plan_file_is_refused(world):
    (world[0] / PLAN_FILE).unlink()
    assert refused(world).codes == ("APPLY_NO_PLAN_FILE",)


def test_an_account_not_on_the_list_is_refused(world):
    assert refused(world, fake=FakeAws(world[2], account="999999999999")).codes == ("APPLY_IDENTITY",)
    assert refused(world, fake=_failing_sts(world)).codes == ("APPLY_IDENTITY",)


def _failing_sts(world):
    fake = FakeAws(world[2])
    fake.fail_sts = True
    return fake


def test_a_destroying_or_open_plan_is_refused_even_though_the_gate_would_be_asked_last(world):
    bad = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("cidr_ipv4", "0.0.0.0/0"))
    err = refused(world, plan=bad)
    assert G.PLAN_OPEN_TO_WORLD in err.codes and not any(c.startswith("APPLY_GATE") for c in err.codes)


def test_a_provenance_record_is_required_and_must_match_the_plan_the_commit_and_the_file(world):
    assert "APPLY_GATE_BLOCKED" in refused(world, provenance=None).codes and "GATE_NO_PROVENANCE" in refused(world, provenance=None).codes
    assert "PROV_COMMIT_MISMATCH" in refused(world, commit_sha="b" * 40).codes
    assert "PROV_TFVARS_MISMATCH" in refused(world, tfvars_bytes=b"{}").codes
    other = mutated(world, lambda p: rule(p)["change"]["after"].__setitem__("description", "changed"))
    assert "PROV_PLAN_MISMATCH" in refused(world, plan=other).codes


def test_a_plan_that_is_not_exactly_the_approved_effect_is_refused(world):
    def widen(plan):
        rule(plan)["change"]["after"]["to_port"] = 9999

    err = refused(world, plan=mutated(world, widen))
    assert "APPLY_GATE_BLOCKED" in err.codes


def test_the_matcher_is_run_again_by_itself_even_if_the_gate_said_pass(world, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(G, "gate", lambda *a, **k: SimpleNamespace(passed=True, codes=()))

    def widen(plan):
        rule(plan)["change"]["after"]["to_port"] = 9999

    assert refused(world, plan=mutated(world, widen)).codes == ("APPLY_MATCHER_BLOCKED",)


def test_a_plan_file_swapped_while_checking_is_refused(world):
    fake = FakeAws(world[2])
    fake.tamper_on_show = True
    assert refused(world, fake=fake).codes == ("APPLY_PLAN_CHANGED",)


def test_a_refusal_never_carries_a_secret_or_ticket_text(world):
    err = refused(world, provenance=None)
    text = str(err)
    assert KEY not in text and SECRET not in text and TOKEN not in text and ACCOUNT not in text


# ----- the runner demands the permit -----


def apply_with(world, permit, settings=S, runner=None):
    fake = runner or FakeAws(world[2])
    R.apply(settings, world[0], PLAN_FILE, permit=permit, runner=fake)
    return fake


def test_the_runner_refuses_an_apply_without_a_permit_on_real_aws(world):
    fake = FakeAws(world[2])
    with pytest.raises(R.TerraformError):
        R.apply(S, world[0], PLAN_FILE, runner=fake)
    assert fake.count("terraform apply") == 0 and fake.count("aws") == 0


def test_the_runner_refuses_a_permit_made_by_hand(world):
    forged = R.ApplyPermit(PLAN_FILE, R.file_sha256(world[0] / PLAN_FILE))
    fake = FakeAws(world[2])
    with pytest.raises(R.TerraformError):
        R.apply(S, world[0], PLAN_FILE, permit=forged, runner=fake)
    assert fake.count("terraform apply") == 0
    with pytest.raises(R.TerraformError):
        R.apply(S, world[0], PLAN_FILE, permit="yes", runner=fake)


def test_the_runner_applies_the_saved_plan_file_only_after_an_identity_check(world):
    permit, _ = authorize(world)
    fake = apply_with(world, permit)
    kinds = fake.kinds()
    assert kinds == ["aws sts get-caller-identity", "terraform apply"]
    assert fake.calls[1][1:] == ["apply", "-input=false", "-no-color", PLAN_FILE]  # a saved plan file, no -var, no fresh plan


def test_the_runner_refuses_when_allow_apply_is_off_even_with_a_permit(world):
    permit, _ = authorize(world)
    fake = FakeAws(world[2])
    with pytest.raises(R.TerraformError):
        R.apply(aws_settings(allow_apply=False), world[0], PLAN_FILE, permit=permit, runner=fake)
    assert fake.calls == []


def test_the_runner_refuses_when_the_plan_file_changed_after_the_permit(world):
    permit, _ = authorize(world)
    (world[0] / PLAN_FILE).write_bytes(b"another plan")
    fake = FakeAws(world[2])
    with pytest.raises(R.TerraformError):
        R.apply(S, world[0], PLAN_FILE, permit=permit, runner=fake)
    assert fake.count("terraform apply") == 0


def test_a_permit_for_one_file_does_not_apply_another_file(world):
    permit, _ = authorize(world)
    (world[0] / "other.bin").write_bytes(b"x")
    fake = FakeAws(world[2])
    with pytest.raises(R.TerraformError):
        R.apply(S, world[0], "other.bin", permit=permit, runner=fake)
    with pytest.raises(R.TerraformError):
        R.run_terraform("apply", ["-input=false", "-no-color", "-auto-approve", PLAN_FILE], S, world[0], permit=permit, runner=fake)
    assert fake.count("terraform apply") == 0


def test_the_runner_refuses_an_apply_when_the_account_is_not_allowed(world):
    permit, _ = authorize(world)
    fake = FakeAws(world[2], account="999999999999")
    with pytest.raises(Exception):
        R.apply(S, world[0], PLAN_FILE, permit=permit, runner=fake)
    assert fake.count("terraform apply") == 0


def test_destroy_is_still_not_a_terraform_command_here(world):
    with pytest.raises(R.TerraformError):
        R.run_terraform("destroy", [], S, world[0], runner=FakeAws())


def test_only_aws_guard_issues_permits():
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    users = []
    for path in list(root.rglob("*.py")):
        if ".venv" in path.parts or "tests" in path.parts or "tools" in path.parts:
            continue
        if "issue_permit" in path.read_text(encoding="utf-8", errors="ignore") and path.name not in ("aws_guard.py", "terraform_runner.py"):
            users.append(str(path.relative_to(root)))
    assert users == []


# ----- plan source on real AWS -----


def test_produce_plan_on_aws_checks_the_vpc_and_the_identity_and_never_applies(tmp_path):
    (tmp_path / "v.json").write_text(json.dumps({"vpc_id": VPC}), encoding="utf-8")
    fake = FakeAws({"resource_changes": []})
    produce_plan(S, tmp_path, "v.json", runner=fake)
    assert fake.kinds() == ["terraform init", "aws sts get-caller-identity", "terraform plan", "terraform show"]
    assert fake.envs[2]["TF_VAR_region"] == "ap-south-1"


def test_produce_plan_on_aws_refuses_a_vpc_not_on_the_list_before_anything_runs(tmp_path):
    (tmp_path / "v.json").write_text(json.dumps({"vpc_id": OTHER_VPC}), encoding="utf-8")
    fake = FakeAws({})
    with pytest.raises(R.TerraformError):
        produce_plan(S, tmp_path, "v.json", runner=fake)
    with pytest.raises(R.TerraformError):
        produce_plan(S, tmp_path, None, runner=fake)
    assert fake.calls == []


# ----- the baseline -----


def baseline_plan(vpc=VPC, extra=None, actions=("create",)):
    entries = [{"address": "aws_security_group.this", "type": "aws_security_group", "change": {"actions": list(actions), "after": {"name": "web-sg", "vpc_id": vpc}}}]
    return {"resource_changes": entries + (extra or [])}


def test_the_baseline_may_only_create_one_group_in_an_allowed_vpc(tmp_path):
    (tmp_path / "b.bin").write_bytes(b"b")

    def run(plan):
        return G.authorize_baseline(S, tmp_path, "b.bin", runner=FakeAws(plan))

    assert run(baseline_plan()).plan_file == "b.bin"
    rule_entry = {"address": "aws_vpc_security_group_ingress_rule.this", "type": "aws_vpc_security_group_ingress_rule", "change": {"actions": ["create"], "after": {}}}
    second_group = {"address": "aws_security_group.two", "type": "aws_security_group", "change": {"actions": ["create"], "after": {"name": "x", "vpc_id": VPC}}}
    for bad in (baseline_plan(extra=[second_group]), baseline_plan(vpc=OTHER_VPC), baseline_plan(extra=[rule_entry]), baseline_plan(actions=("delete", "create")), {"resource_changes": []}):
        with pytest.raises(G.ApplyRefused):
            run(bad)
    with pytest.raises(G.ApplyRefused):
        G.authorize_baseline(aws_settings(allow_apply=False), tmp_path, "b.bin", runner=FakeAws(baseline_plan()))
