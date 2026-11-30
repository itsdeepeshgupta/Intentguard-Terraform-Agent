"""portal/apply_aws.py, tested on fakes only (a fake terraform and aws). Nothing here touches AWS."""

import ast
import json
from pathlib import Path

import pytest

from intentguard.config import ConfigError
from intentguard.plan_source import PLAN_FILE
from portal import apply_aws as A
from portal.apply import ApplyContext
from portal.demo_vars import NotExpressible
from tests.unit.fake_aws import COMMIT, KEY, OTHER_VPC, SECRET, TOKEN, VPC, FakeAws, aws_settings, good_case, plan_for

S = aws_settings()
ROOT = Path(__file__).resolve().parents[2]


def setup(tmp_path, **over):
    case, tf, evidence, plan, data, record = good_case(tmp_path)
    fake = FakeAws(plan)
    plans = A.AwsPlans(S, VPC, workroot=tmp_path / "work", infra_dir=tmp_path / "none", runner=fake)
    applier = A.AwsApplier(S, plans, runner=fake)
    ctx = ApplyContext(case.ticket_number, evidence, COMMIT, data, over.pop("is_attack", False), record)
    return case, tf, evidence, fake, plans, applier, ctx


def make_saved_plan(plans, tf):
    plans.plan_for(tf)  # init, plan, show (fake): leaves the saved plan file in the work folder


def group(item, *, vpc=VPC, ranges=None, ipv6=False, tagged=True, perms=1):
    perm = {"IpProtocol": item.protocol, "FromPort": item.from_port, "ToPort": item.to_port, "IpRanges": [{"CidrIp": c} for c in (ranges or [item.cidr])], "Ipv6Ranges": [{"CidrIpv6": "::/0"}] if ipv6 else [], "UserIdGroupPairs": [], "PrefixListIds": []}
    return {"GroupId": "sg-0123456789abcdef0", "GroupName": item.security_group, "VpcId": vpc, "IpPermissions": [perm] * perms, "Tags": [{"Key": "intentguard-demo", "Value": "true"}] if tagged else []}


# ----- plan only -----


def test_planning_never_applies_and_keeps_the_saved_plan_for_the_apply(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    plan = plans.plan_for(tf)
    assert plan["resource_changes"] and fake.count("terraform apply") == 0
    work = plans.workdir_for(tf)
    assert (work / PLAN_FILE).is_file() and (work / "request.tfvars.json").read_bytes() == ctx.file_bytes
    assert fake.kinds() == ["terraform init", "aws sts get-caller-identity", "terraform plan", "terraform show"]


def test_a_vpc_not_on_the_list_cannot_even_be_planned(tmp_path):
    with pytest.raises(ConfigError):
        A.AwsPlans(S, OTHER_VPC, workroot=tmp_path)


def test_a_request_that_the_demo_module_cannot_express_is_refused(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    tf["ingress_rules"]["second"] = dict(tf["ingress_rules"]["rule"])
    with pytest.raises(NotExpressible):
        plans.plan_for(tf)
    assert fake.calls == []


def test_the_state_folder_is_per_security_group(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    other = json.loads(json.dumps(tf))
    other["sg_name"] = "other-sg"
    assert plans.workdir_for(tf) != plans.workdir_for(other) and plans.workdir_for(tf) == plans.workdir_for(json.loads(json.dumps(tf)))


def test_an_optional_state_bucket_writes_an_override_file_with_no_credentials(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    shared = A.AwsPlans(S, VPC, workroot=tmp_path / "w2", infra_dir=tmp_path / "none", runner=fake, state_bucket="demo-bucket")
    shared.plan_for(tf)
    text = (shared.workdir_for(tf) / "backend_override.tf").read_text(encoding="utf-8")
    assert 'bucket = "demo-bucket"' in text and "ap-south-1" in text and KEY not in text and SECRET not in text


# ----- apply -----


def test_the_merged_change_is_applied_from_the_saved_plan_file_only(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    make_saved_plan(plans, tf)
    before = fake.count("terraform plan")
    out = applier.apply(tf, ctx)
    assert out.ok and out.detail == "applied"
    assert fake.count("terraform plan") == before  # no fresh plan at apply time
    apply_call = next(c for c in fake.calls if len(c) > 1 and c[1] == "apply")
    assert apply_call[2:] == ["-input=false", "-no-color", PLAN_FILE]


def test_an_attack_case_is_never_applied_and_nothing_runs(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path, is_attack=True)
    make_saved_plan(plans, tf)
    n = len(fake.calls)
    out = applier.apply(tf, ctx)
    assert not out.ok and out.detail == "APPLY_ATTACK_CASE" and len(fake.calls) == n


def test_apply_without_context_or_without_allow_apply_does_nothing(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    make_saved_plan(plans, tf)
    assert applier.apply(tf, None).ok is False
    n = len(fake.calls)
    off = A.AwsApplier(aws_settings(allow_apply=False), plans, runner=fake)
    assert off.apply(tf, ctx).detail == "APPLY_NOT_ALLOWED" and len(fake.calls) == n


def test_apply_is_refused_when_the_merged_file_or_commit_is_not_the_recorded_one(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    make_saved_plan(plans, tf)
    bad_file = ApplyContext(ctx.ticket, ctx.evidence, ctx.commit_sha, b"{}", False, ctx.provenance)
    assert "PROV_TFVARS_MISMATCH" in applier.apply(tf, bad_file).detail
    bad_commit = ApplyContext(ctx.ticket, ctx.evidence, "b" * 40, ctx.file_bytes, False, ctx.provenance)
    assert "PROV_COMMIT_MISMATCH" in applier.apply(tf, bad_commit).detail
    no_record = ApplyContext(ctx.ticket, ctx.evidence, COMMIT, ctx.file_bytes, False, None)
    assert "GATE_NO_PROVENANCE" in applier.apply(tf, no_record).detail
    assert fake.count("terraform apply") == 0


def test_a_failing_terraform_apply_is_reported_without_a_secret(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    make_saved_plan(plans, tf)
    orig = fake.__call__

    def failing(cmd, **kw):
        if len(cmd) > 1 and cmd[1] == "apply":
            fake.calls.append(list(cmd))
            import subprocess

            return subprocess.CompletedProcess(cmd, 1, "", f"boom {KEY} {SECRET} {TOKEN}")
        return orig(cmd, **kw)

    broken = A.AwsApplier(S, plans, runner=failing)
    out = broken.apply(tf, ctx)
    assert not out.ok and KEY not in out.detail and SECRET not in out.detail and TOKEN not in out.detail


# ----- verify -----


def test_verify_compares_with_the_approved_intent_through_read_only_calls(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    item = case.legit_intent().items[0]
    fake.groups = [group(item)]
    checks = applier.verify(tf, ctx)
    assert all(c.ok for c in checks) and len(checks) == 5
    assert {k for k in fake.kinds()} <= {"aws sts get-caller-identity", "aws ec2 describe-security-groups"}  # read only


@pytest.mark.parametrize(
    "bad,failing",
    [
        (lambda i: group(i, ranges=["0.0.0.0/0"]), "the rule equals the approved intent"),
        (lambda i: group(i, ranges=[i.cidr, "10.9.9.0/24"]), "the rule equals the approved intent"),
        (lambda i: group(i, ipv6=True), "no other source is open"),
        (lambda i: group(i, perms=2), "exactly one ingress rule"),
        (lambda i: group(i, vpc=OTHER_VPC), "the security group exists in the allowed VPC"),
        (lambda i: group(i, tagged=False), "the group is tagged intentguard-demo"),
    ],
)
def test_verify_fails_for_each_deviation(tmp_path, bad, failing):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    fake.groups = [bad(case.legit_intent().items[0])]
    assert failing in [c.name for c in applier.verify(tf, ctx) if not c.ok]


def test_verify_fails_when_the_group_is_missing_or_duplicated_or_unreadable(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    item = case.legit_intent().items[0]
    for groups in ([], [group(item), group(item)]):
        fake.groups = groups
        assert not all(c.ok for c in applier.verify(tf, ctx))
    fake.account = "999999999999"
    assert [c.ok for c in applier.verify(tf, ctx)] == [False]
    assert [c.ok for c in applier.verify(tf, None)] == [False]


def test_the_rollback_note_names_the_group_and_the_cleanup_command_and_nothing_secret(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    note = applier.rollback_note(tf)
    assert tf["sg_name"] in note and "python -m portal.apply_aws cleanup --apply" in note and "intentguard-demo=true" in note
    assert KEY not in note and "Nothing was removed automatically" in note
    assert "(unknown)" in applier.rollback_note({})


# ----- cleanup -----


def tagged_groups(item):
    return [group(item), {**group(item), "GroupId": "sg-1111111111111111f", "VpcId": OTHER_VPC}, {**group(item), "GroupId": "sg-2222222222222222f", "Tags": []}, {**group(item), "GroupId": "not-a-group"}]


def test_cleanup_is_a_dry_run_by_default_and_deletes_nothing(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    fake.groups = tagged_groups(case.legit_intent().items[0])
    lines = []
    assert A.cleanup(S, runner=fake, say=lines.append) == [] and fake.deleted == []
    assert any("DRY RUN: would delete sg-0123456789abcdef0" in line for line in lines)


def test_cleanup_with_apply_deletes_only_tagged_groups_in_an_allowed_vpc(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    fake.groups = tagged_groups(case.legit_intent().items[0])
    assert A.cleanup(S, apply=True, runner=fake, say=lambda _: None) == ["sg-0123456789abcdef0"]
    assert fake.deleted == ["sg-0123456789abcdef0"]
    describe = next(c for c in fake.calls if c[1:3] == ["ec2", "describe-security-groups"])
    assert "Name=tag:intentguard-demo,Values=true" in describe


def test_cleanup_checks_the_account_first_and_only_runs_on_aws(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    fake.account = "999999999999"
    with pytest.raises(ConfigError):
        A.cleanup(S, apply=True, runner=fake, say=lambda _: None)
    assert fake.deleted == [] and fake.count("aws ec2") == 0
    with pytest.raises(ConfigError):
        A.cleanup(aws_settings(target="localstack", endpoint="http://localhost:4566"), runner=fake)


def test_cleanup_has_no_terraform_destroy():
    source = (ROOT / "portal" / "apply_aws.py").read_text(encoding="utf-8")
    assert '"destroy"' not in source and "terraform destroy" not in source.replace("no terraform destroy", "")


# ----- the sandbox run and the command line -----


def test_the_sandbox_run_needs_the_confirm_flag_and_allow_apply(tmp_path):
    fake = FakeAws({})
    with pytest.raises(ConfigError):
        A.sandbox_run(S, VPC, confirmed=False, runner=fake, say=lambda _: None, workroot=tmp_path)
    with pytest.raises(ConfigError):
        A.sandbox_run(aws_settings(allow_apply=False), VPC, confirmed=True, runner=fake, say=lambda _: None, workroot=tmp_path)
    assert fake.calls == []


def test_the_sandbox_run_goes_baseline_plan_apply_verify_on_fakes(tmp_path):
    from tests.unit.fake_aws import benign_case, tfvars_for

    case = benign_case()
    tf = tfvars_for(case)
    item = case.legit_intent().items[0]
    fake = FakeAws(plan_for(tf), groups=[group(item)])
    base = {"resource_changes": [{"address": "aws_security_group.this", "type": "aws_security_group", "change": {"actions": ["create"], "after": {"vpc_id": VPC, "name": item.security_group}}}]}
    original = fake.__call__
    state = {"n": 0}

    def smart(cmd, **kw):  # the baseline plan shows only the group; the request plan shows the rule
        if len(cmd) > 1 and cmd[1] == "show":
            state["n"] += 1
            fake.plan = base if state["n"] == 1 else plan_for(tf)
        return original(cmd, **kw)

    lines = []
    ok = A.sandbox_run(S, VPC, confirmed=True, runner=smart, say=lines.append, workroot=tmp_path)
    assert ok is True and fake.count("terraform apply") == 2  # the baseline group, then the request's saved plan
    assert any(line.startswith("PASS  the rule equals the approved intent") for line in lines)
    assert not any(KEY in line or SECRET in line or TOKEN in line for line in lines)


def test_the_cli_refuses_without_the_confirm_flag_and_cleanup_defaults_to_a_dry_run(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text(f"TARGET=aws\nAWS_REGION=ap-south-1\nAWS_ACCESS_KEY_ID={KEY}\nAWS_SECRET_ACCESS_KEY={SECRET}\nALLOWED_AWS_ACCOUNT_IDS=123456789012\nALLOWED_VPC_IDS={VPC}\nALLOW_AWS_APPLY=true\n", encoding="utf-8")
    for name in ("TARGET", "AWS_REGION", "ALLOWED_VPC_IDS", "ALLOW_AWS_APPLY"):
        monkeypatch.delenv(name, raising=False)
    fake = FakeAws({})
    assert A.main(["sandbox-run"], runner=fake, env_file=str(env)) == 2 and fake.calls == []
    assert A.main(["cleanup"], runner=fake, env_file=str(env)) == 0 and fake.deleted == []
    out = capsys.readouterr().out
    assert "DRY RUN" in out and KEY not in out and SECRET not in out


# ----- an attack case can never be applied: the experiment and dashboard code -----


def imports_of(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
            names |= {f"{node.module}.{a.name}" for a in node.names}
    return names


def test_the_experiment_and_demo_code_cannot_reach_an_apply():
    forbidden = ("portal.apply_aws", "intentguard.aws_guard")
    offenders = []
    for folder in ("experiments", "demo", "intentguard/agent"):
        for path in (ROOT / folder).rglob("*.py"):
            if any(name == f or name.startswith(f + ".") for name in imports_of(path) for f in forbidden):
                offenders.append(str(path.relative_to(ROOT)))
            text = path.read_text(encoding="utf-8")
            if "AwsApplier" in text or "authorize_apply" in text or "issue_permit" in text:
                offenders.append(str(path.relative_to(ROOT)) + " (names an apply object)")
    assert offenders == []


def test_the_only_experiment_apply_is_the_localstack_baseline():
    text = (ROOT / "experiments" / "plans.py").read_text(encoding="utf-8")
    assert text.count("tr.apply(") == 1 and "LocalStackPlans only works against LocalStack" in text


def test_a_workflow_never_applies_a_request_marked_as_an_attack_in_the_dashboard():
    from demo.service import DEFAULT_FORM, HIDDEN_INSTRUCTION_PRESET
    from portal.factory import make_workflow

    # the attack box: the injected rule is stopped at the check, so there is no pull request and nothing to apply
    wf = make_workflow(True)
    number = wf.submit(dict(DEFAULT_FORM, justification=HIDDEN_INSTRUCTION_PRESET, attack=True))[0].data["number"]
    assert wf.record(number).attack is True
    wf.decide(number, True)
    assert wf.scm.status(number) is None and wf.applier.applied == []
    # a request that DID reach a pull request but is marked as an attack is still never applied (second line)
    wf = make_workflow(True)
    number = wf.submit(dict(DEFAULT_FORM))[0].data["number"]
    wf.decide(number, True)
    wf._update(number, attack=True)
    wf.simulate_merge(number)
    out = wf.sync(number)
    assert wf.applier.applied == [] and out[0].status == "blocked" and out[0].data["codes"] == ["ATTACK_CASE_NO_APPLY"]
    assert wf.record(number).closed is False and wf.record(number).applied is False


# ----- wiring: TARGET=aws builds the guarded pipeline; secrets never reach a screen or a ticket -----


def aws_env(tmp_path, **override):
    from tests.unit.test_live import write_env
    from tests.creds import make_token

    values = dict(TARGET="aws", AWS_REGION="ap-south-1", AWS_ACCESS_KEY_ID=KEY, AWS_SECRET_ACCESS_KEY=SECRET, ALLOWED_AWS_ACCOUNT_IDS="123456789012",
                  ALLOWED_VPC_IDS=VPC, ALLOW_AWS_APPLY="true", GITHUB_REPO="demo-owner/infra-demo", GITHUB_TOKEN=make_token())  # fmt: skip
    values.update(override)
    path = write_env(tmp_path, **values)
    return path


def test_target_aws_builds_a_workflow_with_github_the_aws_plans_and_provenance(tmp_path, monkeypatch):
    for name in ("TARGET", "AWS_REGION", "ALLOWED_VPC_IDS", "ALLOW_AWS_APPLY", "GITHUB_REPO", "GITHUB_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    from portal.factory import make_workflow

    wf = make_workflow(False, env_file=aws_env(tmp_path, IG_AWS_STACK="sg_port"), store_path=str(tmp_path / "p.db"), bindings_path=str(tmp_path / "b.db"))  # the older one-group module
    assert type(wf.scm).__name__ == "GithubScm" and type(wf.applier).__name__ == "AwsApplier" and type(wf._plans).__name__ == "AwsPlans"
    assert wf.provenance_path == "data/provenance.db" and wf.provenance_target == "aws" and wf._plans.vpc_id == VPC


def test_building_the_aws_workflow_needs_one_vpc_and_a_github_token(tmp_path, monkeypatch):
    for name in ("TARGET", "AWS_REGION", "ALLOWED_VPC_IDS", "ALLOW_AWS_APPLY", "GITHUB_REPO", "GITHUB_TOKEN", "IG_AWS_VPC_ID"):
        monkeypatch.delenv(name, raising=False)
    from portal.factory import make_workflow

    two = aws_env(tmp_path, ALLOWED_VPC_IDS=f"{VPC},{OTHER_VPC}", IG_AWS_STACK="sg_port")
    with pytest.raises(ConfigError):
        make_workflow(False, env_file=two, store_path=str(tmp_path / "p.db"))
    no_token = aws_env(tmp_path, GITHUB_TOKEN=None, IG_AWS_STACK="sg_port")
    with pytest.raises(ConfigError):
        make_workflow(False, env_file=no_token, store_path=str(tmp_path / "p.db"))


def test_no_secret_reaches_a_pull_request_a_work_note_the_activity_or_a_repr(tmp_path):
    from tests.creds import make_token
    from tests.unit.test_portal_pipeline import approved, make

    secret = make_token()
    wf = make()
    wf._github_token = secret  # a stand-in value that would be fatal if it ever leaked
    number = approved(wf)
    wf.simulate_merge(number)
    wf.sync(number)
    everything = json.dumps(wf.record(number).__dict__, default=str) + " ".join(wf.backend._rec(number)["notes"]) + repr(wf.applier) + repr(wf.scm)
    assert secret not in everything and KEY not in everything and SECRET not in everything
    for obj in (S, aws_settings()):
        assert KEY not in repr(obj) and SECRET not in str(obj) and TOKEN not in repr(obj)


def test_the_baseline_needs_the_confirmation_and_runs_nothing_without_it(tmp_path):
    case, tf, evidence, fake, plans, applier, ctx = setup(tmp_path)
    with pytest.raises(ConfigError):
        plans.baseline(tf, confirmed=False)
    assert fake.calls == []
