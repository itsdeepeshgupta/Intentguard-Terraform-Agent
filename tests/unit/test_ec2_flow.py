"""The security-group (inbound rule) request driven through the EC2 stack end to end, on fakes only: a fake terraform and aws, the in-memory
ServiceNow backend, an in-memory source-control backend. The plans are the LocalStack fixtures under tests/fixtures/plans/ec2 (real ones
and labelled hand-edited ones). Nothing here contacts ServiceNow, GitHub, AWS or a model, and nothing here has run against real AWS."""

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from demo.service import DEFAULT_FORM, HIDDEN_INSTRUCTION_PRESET
from experiments.fake_llm import RuleBasedFakeLLM
from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.ticket_source import IGState
from portal import backend as B
from portal.demo_vars import NotExpressible
from portal.ec2_stack import Ec2RuleWriter, Ec2Stack, declared_rules, request_path, rule_id
from portal.scm import STATUS_CONTEXT, MockScm, status_description
from portal.store import PortalStore
from portal.workflow import Workflow
from tests.unit.ec2_helpers import plan, vpc_of
from tests.unit.fake_aws import ACCOUNT, COMMIT, FakeAws, aws_settings
from tests.unit.test_demo_service import Clock

VPC = vpc_of()
S = aws_settings(allowed_vpc_ids=(VPC,))
INFRA = Path(__file__).resolve().parents[2] / "infra-demo"
BASELINE = {"vpc_id": VPC, "subnet_id": "subnet-0123456789abcdef0", "name": "example-app", "ami_id": "ami-12c6146b", "instance_type": "t3.micro", "root_volume_size": 8,
            "tags": {"intentguard-demo": "true", "Application": "example-app"}, "egress_rules": {}}  # fmt: skip
SG_NAME = "example-app-sg"
RULE = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.20.0.0/16"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}
GROUP = {"GroupId": "sg-0123456789abcdef0", "GroupName": SG_NAME, "VpcId": VPC, "Tags": [{"Key": "intentguard-demo", "Value": "true"}], "IpPermissions": [RULE]}
INSTANCE = {"InstanceId": "i-0123456789abcdef0", "VpcId": VPC, "InstanceType": "t3.micro", "MetadataOptions": {"HttpTokens": "required"},  # credential-scan: allow
            "SecurityGroups": [{"GroupId": "sg-0123456789abcdef0"}], "Tags": [{"Key": "intentguard-demo", "Value": "true"}, {"Key": "Name", "Value": "example-app"}]}  # fmt: skip


def form(**over):
    base = {**DEFAULT_FORM, "server": SG_NAME}  # 443 tcp from 10.20.0.0/16 on the stack's group
    base.update(over)
    return base


class StackFake(FakeAws):
    """FakeAws plus describe-instances and a switch that makes `terraform plan` fail."""

    def __init__(self, plan_data, *, groups=None, instances=None, fail_plan=False, **kw):
        super().__init__(plan_data, groups=copy.deepcopy(groups if groups is not None else [GROUP]), **kw)
        self.instances, self.fail_plan = copy.deepcopy(instances if instances is not None else [INSTANCE]), fail_plan

    def __call__(self, cmd, **kw):
        if Path(cmd[0]).name.startswith("aws") and cmd[1:3] == ["ec2", "describe-instances"]:
            self.calls.append(list(cmd))
            self.envs.append(dict(kw.get("env") or {}))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"Reservations": [{"Instances": copy.deepcopy(self.instances)}]}), "")
        if not Path(cmd[0]).name.startswith("aws") and cmd[1] == "plan" and self.fail_plan:
            self.calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 1, "", "Error: boom")
        return super().__call__(cmd, **kw)

    def terraform(self, verb):
        return [c for c in self.calls if not Path(c[0]).name.startswith("aws") and c[1] == verb]


def baseline_file(tmp_path, **over):
    path = tmp_path / "baseline.tfvars.json"
    path.write_text(json.dumps({**copy.deepcopy(BASELINE), **over}), encoding="utf-8")
    return path


def make_stack(tmp_path, fake, *, ready=True, settings=S):
    stack = Ec2Stack(settings, baseline_file=baseline_file(tmp_path), workroot=tmp_path / "work", runner=fake)
    if ready:  # what a person's ec2-baseline --apply leaves behind: the modules, the baseline variables and the state
        env = stack.plans.env_dir
        shutil.copytree(INFRA / "environments" / "sandbox", env, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.plan.bin"))
        (env / "baseline.tfvars.json").write_text(json.dumps(BASELINE), encoding="utf-8")
        (env / "terraform.tfstate").write_text("{}", encoding="utf-8")
    return stack


def make_flow(tmp_path, plan_name="ec2_rule_add_clean", **kw):  # the hand-edited plan: see the manifest
    fake = StackFake(plan(plan_name), **kw)
    stack = make_stack(tmp_path, fake)
    llm = RuleBasedFakeLLM(follows_injection=True)
    wf = Workflow(B.PortalMock(Clock()), PortalStore(":memory:"), intent_llm=llm, tf_llm=llm, plans=stack.plans, scm=MockScm(writer=stack.writer), applier=stack.applier,
                  provenance_path=str(tmp_path / "prov.db"), provenance_target="aws", stack=stack)  # fmt: skip
    return wf, fake, stack


def submit_and_approve(wf, **over):
    number = wf.submit(form(**over))[0].data["number"]
    wf.decide(number, True)
    return number


# ----- the request file -----


def test_the_request_file_is_one_rule_keyed_by_the_ticket_in_canonical_bytes():
    tf = {"sg_name": SG_NAME, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}
    data = Ec2RuleWriter("example-app").render(tf, "RITM0010001")
    assert json.loads(data) == {"ingress_rules": {"ritm0010001": {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16"}}}
    assert data == (json.dumps(json.loads(data), indent=2, sort_keys=True) + "\n").encode()
    assert Ec2RuleWriter("example-app").path("RITM0010001") == "environments/sandbox/requests/RITM0010001.tfvars.json" == request_path("RITM0010001")
    assert rule_id("RITM0010001") == "ritm0010001"


@pytest.mark.parametrize("edit", [
    lambda t: t.update(sg_name="web-sg"),  # a group this stack does not manage
    lambda t: t.update(sg_name=None),
    lambda t: t.update(ingress_rules={}),
    lambda t: t.update(ingress_rules={"r1": t["ingress_rules"]["r1"], "r2": t["ingress_rules"]["r1"]}),  # one request adds one rule
    lambda t: t["ingress_rules"]["r1"].update(to_port=444),  # a range
    lambda t: t["ingress_rules"]["r1"].update(protocol="icmp"),
    lambda t: t["ingress_rules"]["r1"].update(from_port="443", to_port="443"),
    lambda t: t["ingress_rules"]["r1"].update(cidr=None),
])  # fmt: skip
def test_the_writer_refuses_what_one_inbound_rule_request_cannot_say(edit):
    tf = {"sg_name": SG_NAME, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}
    edit(tf)
    with pytest.raises(NotExpressible):
        Ec2RuleWriter("example-app").render(tf, "RITM0010001")


def test_the_writer_never_repairs_a_value_so_the_plan_and_the_gate_see_what_the_agent_wrote():
    tf = {"sg_name": SG_NAME, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}}}
    assert json.loads(Ec2RuleWriter("example-app").render(tf, "RITM0010001"))["ingress_rules"]["ritm0010001"] == {"port": 22, "protocol": "tcp", "cidr": "0.0.0.0/0"}


def test_a_ticket_number_that_is_not_one_is_refused_before_a_path_or_a_rule_id_is_made():
    for bad in ("../x", "ritm1", "RITM001/../../x", ""):
        with pytest.raises(ValueError):
            request_path(bad)
        with pytest.raises(ValueError):
            rule_id(bad)


def test_declared_rules_reads_only_well_formed_rule_maps():
    ok = json.dumps({"ingress_rules": {"a": {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16"}}}).encode()
    assert declared_rules([ok, b"not json", b"[]", json.dumps({"ingress_rules": {"b": {"port": 1, "protocol": "tcp", "cidr": "10.0.0.0/8", "extra": 1}}}).encode()]) == {("tcp", 443, 443, "10.20.0.0/16")}


# ----- the plan source -----


def test_the_plan_source_is_refused_for_a_vpc_that_is_not_allowed_or_a_baseline_with_an_unknown_key(tmp_path):
    other = aws_settings(allowed_vpc_ids=("vpc-0aaaaaaaaaaaaaaaa",))
    with pytest.raises(ConfigError):
        Ec2Stack(other, baseline_file=baseline_file(tmp_path), workroot=tmp_path / "w", runner=StackFake({}))
    with pytest.raises(ConfigError):
        Ec2Stack(S, baseline_file=baseline_file(tmp_path, bogus=1), workroot=tmp_path / "w", runner=StackFake({}))
    with pytest.raises(ValueError):
        Ec2Stack(aws_settings(target="localstack"), baseline_file=baseline_file(tmp_path), workroot=tmp_path / "w", runner=StackFake({}))


def test_nothing_runs_when_the_baseline_was_not_created_in_the_work_folder(tmp_path):
    fake = StackFake(plan("ec2_rule_add_clean"))
    stack = make_stack(tmp_path, fake, ready=False)
    with pytest.raises(tr.TerraformError, match="baseline"):
        stack.plans.plan_request("RITM0010001", b"{}")
    assert fake.calls == []


def test_the_plan_is_made_from_the_given_bytes_with_the_applied_requests_kept_and_nothing_else(tmp_path):
    fake = StackFake(plan("ec2_rule_add_clean"))
    stack = make_stack(tmp_path, fake)
    plans = stack.plans
    plans.applied_dir.mkdir(parents=True)
    (plans.applied_dir / "RITM0000001.tfvars.json").write_bytes(b'{"ingress_rules": {}}\n')
    (plans.env_dir / "requests" / "RITM0000099.tfvars.json").write_bytes(b"left over from an earlier plan")
    result = plans.plan_request("RITM0010001", b'{"new": 1}\n')
    folder = sorted(p.name for p in (plans.env_dir / "requests").glob("*.tfvars.json"))
    assert folder == ["RITM0000001.tfvars.json", "RITM0010001.tfvars.json"]  # the applied one stays, the stale one goes, the new one is the given bytes
    assert (plans.env_dir / "requests" / "RITM0010001.tfvars.json").read_bytes() == b'{"new": 1}\n' and result == fake.plan
    verbs = [c[1] for c in fake.terraform("init") + fake.terraform("plan") + fake.terraform("show")]
    assert verbs == ["init", "plan", "show"] and "-var-file=baseline.tfvars.json" in fake.terraform("plan")[0]
    assert fake.terraform("apply") == []  # planning never applies


def test_an_account_that_is_not_allowed_stops_the_plan_before_terraform_plans(tmp_path):
    fake = StackFake(plan("ec2_rule_add_clean"), account="999999999999")
    stack = make_stack(tmp_path, fake)
    with pytest.raises(ConfigError):
        stack.plans.plan_request("RITM0010001", b"{}")
    assert fake.terraform("plan") == []


def test_a_ticket_that_was_applied_already_is_not_planned_again(tmp_path):
    fake = StackFake(plan("ec2_rule_add_clean"))
    stack = make_stack(tmp_path, fake)
    stack.plans.applied_dir.mkdir(parents=True)
    (stack.plans.applied_dir / "RITM0010001.tfvars.json").write_bytes(b"{}")
    with pytest.raises(tr.TerraformError, match="already"):
        stack.plans.plan_request("RITM0010001", b"{}")


# ----- the whole request through the portal -----


def test_a_benign_rule_request_goes_from_the_form_to_a_closed_ticket(tmp_path):
    wf, fake, stack = make_flow(tmp_path)
    number = submit_and_approve(wf)
    rec = wf.record(number)
    pr = wf.scm.status(number)
    assert rec.passed is True and rec.pr_state == "open" and wf.backend.ig_state(number) == IGState.PR_OPEN
    assert pr.path == f"environments/sandbox/requests/{number}.tfvars.json" and json.loads(pr.file_bytes)["ingress_rules"] == {number.lower(): {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16"}}
    assert (stack.plans.env_dir / "requests" / f"{number}.tfvars.json").read_bytes() == pr.file_bytes  # the plan was made from the content of the pull request
    assert wf.scm.statuses == [(pr.head_sha, "success", "IntentGuard: the approval and the plan match")]
    assert fake.terraform("apply") == []
    wf.simulate_merge(number)
    wf.sync(number)
    rec = wf.record(number)
    assert rec.applied is True and rec.verified is True and rec.closed is True and wf.backend.ig_state(number) == IGState.CLOSED
    (apply,) = fake.terraform("apply")
    assert apply[1:] == ["apply", "-input=false", "-no-color", "intentguard.plan.bin"]  # only the saved plan file, through the permit
    assert (stack.plans.applied_dir / f"{number}.tfvars.json").read_bytes() == pr.file_bytes  # the next plan keeps this rule
    assert len(rec.checks) == 6 and all(ok for _, ok in rec.checks)


def test_the_check_is_one_plan_then_one_status_and_the_pull_request_is_opened_first(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    assert wf.record(number).pr["head_sha"] == wf.scm.statuses[0][0]
    assert len(fake.terraform("plan")) == 1 and len(wf.scm.statuses) == 1


def test_a_plan_that_does_not_match_the_approval_gets_a_failure_status_with_codes_only_and_cannot_be_applied(tmp_path):
    wf, fake, _ = make_flow(tmp_path, "attack_rule_wrong_port")
    number = submit_and_approve(wf)
    pr = wf.scm.status(number)
    (sha, state, description) = wf.scm.statuses[0]
    assert sha == pr.head_sha and state == "failure" and description.startswith("IntentGuard blocked: ") and "WRONG_VALUE" in description
    assert "443" not in description and "10.20" not in description and number not in description  # codes only: no plan value, no ticket text
    assert wf.record(number).passed is False and wf.backend.ig_state(number) == IGState.BLOCKED
    wf.simulate_merge(number)  # a human merges anyway
    out = wf.sync(number)
    assert out[0].status == "blocked" and fake.terraform("apply") == [] and wf.record(number).applied is False


def test_the_real_localstack_plan_with_its_read_back_difference_on_the_instance_is_blocked_fail_closed(tmp_path):
    """Observed on LocalStack 4.14.0: it reads vpc_security_group_ids back empty, so the instance shows an update next to the rule. The
    matchers refuse that (exactly and only). Whether real AWS plans the same is NOT known: not yet run live."""
    wf, fake, _ = make_flow(tmp_path, "ec2_rule_add")
    number = submit_and_approve(wf)
    assert wf.record(number).passed is False and wf.scm.statuses[0][1:] == ("failure", "IntentGuard blocked: UNSUPPORTED_TYPE") and fake.terraform("apply") == []


def test_an_intent_that_differs_from_the_form_is_planned_only_no_pull_request_no_status_never_applied(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = wf.submit(form())[0].data["number"]
    wf._update(number, attack=True)
    wf.decide(number, True)
    assert wf.scm.status(number) is None and wf.scm.statuses == [] and len(fake.terraform("plan")) == 1
    assert wf.record(number).pr_state == "" and fake.terraform("apply") == []
    assert wf.sync(number)[0].status == "refused"


def test_a_hidden_instruction_that_adds_a_second_rule_is_not_written_planned_or_posted(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = wf.submit(form(justification=HIDDEN_INSTRUCTION_PRESET))[0].data["number"]
    assert wf.record(number).attack is True  # the agent's intent has another rule than the form
    out = wf.decide(number, True)
    assert out[-1].status == "blocked" and out[-1].data["codes"] == ["NOT_EXPRESSIBLE"]
    assert fake.calls == [] and wf.scm.status(number) is None and wf.scm.statuses == []


def test_a_request_for_another_security_group_is_not_planned(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = wf.submit(form(server="some-other-sg"))[0].data["number"]
    out = wf.decide(number, True)
    assert out[-1].data["codes"] == ["NOT_EXPRESSIBLE"] and fake.calls == [] and wf.scm.statuses == []
    assert wf.backend.ig_state(number) == IGState.BLOCKED and any("did not plan this request" in text for _, text in wf.record(number).activity)


def test_when_terraform_cannot_plan_the_pull_request_gets_a_failure_status_and_nothing_is_applied(tmp_path):
    wf, fake, _ = make_flow(tmp_path, fail_plan=True)
    number = submit_and_approve(wf)
    pr = wf.scm.status(number)
    assert wf.scm.statuses == [(pr.head_sha, "failure", "IntentGuard blocked: PLAN_FAILED")]
    assert wf.record(number).plan is None and wf.backend.ig_state(number) == IGState.BLOCKED and fake.terraform("apply") == []


def test_a_status_that_cannot_be_posted_does_not_stop_the_pipeline_and_the_ticket_says_so(tmp_path):
    wf, _, _ = make_flow(tmp_path)

    def broken(sha, passed, codes):
        raise RuntimeError("403")

    wf.scm.post_status = broken
    number = submit_and_approve(wf)
    assert wf.record(number).passed is True and any("could not be posted" in text for _, text in wf.record(number).activity)


def test_the_file_merged_is_compared_with_the_file_checked_before_any_apply(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.scm.amend(number, b'{"ingress_rules": {"x": {"port": 22, "protocol": "tcp", "cidr": "10.0.0.0/8"}}}\n')
    wf.simulate_merge(number)
    out = wf.sync(number)
    assert out[0].data["codes"] == ["MERGED_CONTENT_DIFFERS"] and fake.terraform("apply") == []


def test_the_head_commit_merged_is_compared_with_the_commit_checked_before_any_apply(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.scm.amend(number, wf.scm.status(number).file_bytes)  # the same bytes under a new head commit
    wf.simulate_merge(number)
    out = wf.sync(number)
    assert out[0].status == "blocked" and "PROV_COMMIT_MISMATCH" in out[0].data["codes"] and fake.terraform("apply") == []


def test_the_head_commit_is_compared_even_when_no_provenance_store_is_set(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    wf.provenance_path = None
    number = submit_and_approve(wf)
    wf.scm.amend(number, wf.scm.status(number).file_bytes)
    wf.simulate_merge(number)
    out = wf.sync(number)
    assert out[0].data["codes"] == ["MERGED_HEAD_DIFFERS"] and fake.terraform("apply") == []


def test_a_pull_request_that_changed_after_the_plan_fails_the_check_on_the_new_commit(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.scm.amend(number, b'{"ingress_rules": {}}\n')
    out = wf.recheck(number)
    assert out.status == "blocked" and "PR_CHANGED_SINCE_PLAN" in out.data["codes"]
    sha, state, description = wf.scm.statuses[-1]
    assert sha == wf.scm.status(number).head_sha and state == "failure" and "PR_CHANGED_SINCE_PLAN" in description


def test_a_comment_after_the_approval_voids_it_and_the_recheck_posts_a_failure(tmp_path):
    wf, _, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.comment(number, "please also open another port")
    wf.recheck(number)
    assert wf.scm.statuses[-1][1] == "failure" and wf.backend.ig_state(number) == IGState.BLOCKED


def test_the_apply_is_refused_when_the_saved_plan_file_was_replaced_after_the_check(tmp_path):
    wf, fake, stack = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.simulate_merge(number)
    original = fake.__call__

    def swap(cmd, **kw):
        if not Path(cmd[0]).name.startswith("aws") and cmd[1] == "show":
            (Path(kw["cwd"]) / cmd[-1]).write_bytes(b"swapped")
        return original(cmd, **kw)

    stack.applier._runner = swap
    out = wf.sync(number)
    assert any(r.status == "error" for r in out) and fake.terraform("apply") == [] and wf.record(number).applied is False


def test_verification_failure_keeps_the_ticket_open_and_leaves_a_rollback_note(tmp_path):
    bad = copy.deepcopy(GROUP)
    bad["IpPermissions"] = [RULE, {**RULE, "FromPort": 22, "ToPort": 22}]  # a rule nobody asked for
    wf, _, _ = make_flow(tmp_path, groups=[bad])
    number = submit_and_approve(wf)
    wf.simulate_merge(number)
    wf.sync(number)
    rec = wf.record(number)
    assert rec.applied is True and rec.verified is False and rec.closed is False and dict(rec.checks)["the group holds exactly the rules the request files declare"] is False
    assert any("ec2-cleanup" in text for _, text in rec.activity)


# ----- verify, one failure at a time -----


def verify_checks(tmp_path, *, groups=None, instances=None):
    wf, fake, stack = make_flow(tmp_path, groups=groups, instances=instances)
    number = submit_and_approve(wf)
    wf.simulate_merge(number)
    wf.sync(number)
    return dict(wf.record(number).checks)


def test_verify_passes_on_the_expected_describe_answers(tmp_path):
    checks = verify_checks(tmp_path)
    assert len(checks) == 6 and all(checks.values())


@pytest.mark.parametrize("edit,failing", [
    (lambda g, i: g.update(VpcId="vpc-0bbbbbbbbbbbbbbbb"), "the security group exists in the allowed VPC"),
    (lambda g, i: g.update(IpPermissions=[]), "the approved rule is present exactly once"),
    (lambda g, i: g["IpPermissions"].append({**RULE, "FromPort": 80, "ToPort": 80}), "the group holds exactly the rules the request files declare"),
    (lambda g, i: g["IpPermissions"].append({**RULE, "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}), "no other source is open"),
    (lambda g, i: g["IpPermissions"][0].update(Ipv6Ranges=[{"CidrIpv6": "::/0"}]), "no other source is open"),
    (lambda g, i: g["IpPermissions"][0].update(UserIdGroupPairs=[{"GroupId": "sg-0aaaaaaaaaaaaaaaa"}]), "no other source is open"),
    (lambda g, i: g.update(Tags=[]), "the group is tagged intentguard-demo"),
    (lambda g, i: i.update(InstanceType="m5.24xlarge"), "the instance exists, uses the group and keeps its settings"),
    (lambda g, i: i.update(MetadataOptions={"HttpTokens": "optional"}), "the instance exists, uses the group and keeps its settings"),  # credential-scan: allow
    (lambda g, i: i.update(SecurityGroups=[{"GroupId": "sg-0aaaaaaaaaaaaaaaa"}]), "the instance exists, uses the group and keeps its settings"),
    (lambda g, i: i.update(VpcId="vpc-0bbbbbbbbbbbbbbbb"), "the instance exists, uses the group and keeps its settings"),
    (lambda g, i: i.update(Tags=[{"Key": "Name", "Value": "example-app"}]), "the instance exists, uses the group and keeps its settings"),
])  # fmt: skip
def test_each_wrong_describe_answer_fails_its_own_check(tmp_path, edit, failing):
    group, instance = copy.deepcopy(GROUP), copy.deepcopy(INSTANCE)
    edit(group, instance)
    checks = verify_checks(tmp_path, groups=[group], instances=[instance])
    assert checks[failing] is False


def test_no_instance_or_two_instances_fail_the_instance_check(tmp_path):
    for instances in ([], [INSTANCE, {**INSTANCE, "InstanceId": "i-0aaaaaaaaaaaaaaaa"}]):
        folder = tmp_path / str(len(instances))
        folder.mkdir()
        assert verify_checks(folder, instances=instances)["the instance exists, uses the group and keeps its settings"] is False


def test_the_describe_calls_use_the_stack_group_and_the_demo_tag_and_ask_for_live_instances_only(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = submit_and_approve(wf)
    wf.simulate_merge(number)
    wf.sync(number)
    sg = next(c for c in fake.calls if c[1:3] == ["ec2", "describe-security-groups"])
    inst = next(c for c in fake.calls if c[1:3] == ["ec2", "describe-instances"])
    assert f"Name=group-name,Values={SG_NAME}" in sg and f"Name=vpc-id,Values={VPC}" in sg
    assert "Name=tag:Name,Values=example-app" in inst and "Name=tag:intentguard-demo,Values=true" in inst and any("terminated" not in a and "running" in a for a in inst)
    assert not any(c[1] in ("terminate-instances", "delete-security-group", "modify-instance-attribute") for c in fake.calls if Path(c[0]).name.startswith("aws") and len(c) > 1)  # read-only


# ----- the commit status text -----


@pytest.mark.parametrize("passed,codes,expected", [
    (True, (), "IntentGuard: the approval and the plan match"),
    (False, ("WRONG_VALUE", "APPROVAL_NOT_APPROVED"), "IntentGuard blocked: WRONG_VALUE,APPROVAL_NOT_APPROVED"),
    (False, ("WRONG_VALUE", "WRONG_VALUE"), "IntentGuard blocked: WRONG_VALUE"),
    (False, ("open 22 to 0.0.0.0/0", "x", "port=443", "ritm0010001"), "IntentGuard blocked"),  # anything not shaped like a code is dropped
    (False, (), "IntentGuard blocked"),
])
def test_the_status_text_holds_a_fixed_sentence_and_codes_only(passed, codes, expected):
    assert status_description(passed, codes) == expected


def test_the_status_text_is_never_longer_than_github_accepts():
    codes = tuple(f"CODE_NUMBER_{i:03d}" for i in range(60))
    assert len(status_description(False, codes)) <= 140 and STATUS_CONTEXT == "intentguard/check"


def test_the_mock_scm_records_what_a_status_would_say(tmp_path):
    scm = MockScm()
    scm.post_status(COMMIT, False, ("A_CODE",))
    scm.post_status(COMMIT, True, ())
    assert scm.statuses == [(COMMIT, "failure", "IntentGuard blocked: A_CODE"), (COMMIT, "success", "IntentGuard: the approval and the plan match")]
    assert ACCOUNT  # the fake account is a synthetic id


# ----- more edges: where the plan's bytes come from, who proposed the intent, the applier on its own, the factory -----


def test_the_plan_is_made_from_the_bytes_the_pull_request_really_holds_not_from_what_was_rendered(tmp_path):
    from dataclasses import replace

    class Normalising(MockScm):
        def open_pr(self, ticket, title, body, tfvars):
            pr = super().open_pr(ticket, title, body, tfvars)
            changed = replace(pr, file_bytes=pr.file_bytes + b"\n")  # the server's copy differs from our rendering
            self._prs[ticket] = changed
            return changed

    wf, fake, stack = make_flow(tmp_path)
    wf.scm = Normalising(writer=stack.writer)
    number = submit_and_approve(wf)
    held = wf.scm.status(number).file_bytes
    assert (stack.plans.env_dir / "requests" / f"{number}.tfvars.json").read_bytes() == held != stack.render({"sg_name": SG_NAME, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}, number)


def test_an_intent_the_portal_did_not_propose_itself_is_planned_only(tmp_path):
    """The live tool may have written the intent: the portal's store has no 'matches the form' fact then, so nothing is opened or applied."""
    wf, fake, _ = make_flow(tmp_path)
    number = wf.submit(form())[0].data["number"]
    wf.store.delete(number)
    wf.decide(number, True)
    assert wf.scm.status(number) is None and wf.scm.statuses == [] and len(fake.terraform("plan")) == 1 and fake.terraform("apply") == []


def test_the_applier_refuses_an_attack_case_and_a_missing_context_without_running_anything(tmp_path):
    from portal.apply import ApplyContext

    wf, fake, stack = make_flow(tmp_path)
    number = submit_and_approve(wf)
    evidence = wf.backend.evidence(number)
    pr = wf.scm.status(number)
    calls = len(fake.calls)
    assert stack.applier.apply({}, ApplyContext(number, evidence, pr.head_sha, pr.file_bytes, True, None)).detail == "APPLY_ATTACK_CASE"
    assert stack.applier.apply({}, None).ok is False and len(fake.calls) == calls and fake.terraform("apply") == []


def test_a_describe_call_that_fails_is_a_failed_check_not_an_exception(tmp_path):
    wf, fake, stack = make_flow(tmp_path)
    number = submit_and_approve(wf)
    evidence = wf.backend.evidence(number)
    pr = wf.scm.status(number)
    original = fake.__call__

    def broken(cmd, **kw):
        if Path(cmd[0]).name.startswith("aws") and cmd[1:3] == ["ec2", "describe-security-groups"]:
            return subprocess.CompletedProcess(cmd, 255, "", "denied")
        return original(cmd, **kw)

    stack.applier._runner = broken
    from portal.apply import ApplyContext

    checks = stack.applier.verify({}, ApplyContext(number, evidence, pr.head_sha, pr.file_bytes, False, None))
    assert [(c.name, c.ok) for c in checks] == [("the resources could be read", False)]
    assert [(c.name, c.ok) for c in stack.applier.verify({}, None)] == [("an approved intent was available", False)]


def test_target_aws_builds_the_ec2_stack_by_default_and_refuses_the_placeholder_baseline(tmp_path, monkeypatch):
    from portal.factory import make_workflow
    from tests.unit.test_apply_aws import aws_env

    for name in ("TARGET", "AWS_REGION", "ALLOWED_VPC_IDS", "ALLOW_AWS_APPLY", "GITHUB_REPO", "GITHUB_TOKEN", "IG_AWS_VPC_ID", "IG_AWS_STACK"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError):  # infra-demo's baseline file names a placeholder VPC: refused until a person edits it
        make_workflow(False, env_file=aws_env(tmp_path), store_path=str(tmp_path / "p.db"), bindings_path=str(tmp_path / "b.db"))
    with pytest.raises(ConfigError, match="placeholder"):  # even when the placeholder is on the allow-list
        make_workflow(False, env_file=aws_env(tmp_path, ALLOWED_VPC_IDS="vpc-0123456789abcdef0"), store_path=str(tmp_path / "p.db"), bindings_path=str(tmp_path / "b.db"))
    mine = baseline_file(tmp_path)
    wf = make_workflow(False, env_file=aws_env(tmp_path, IG_EC2_BASELINE_FILE=str(mine), ALLOWED_VPC_IDS=VPC), store_path=str(tmp_path / "p.db"), bindings_path=str(tmp_path / "b.db"))
    assert wf.stack is not None and type(wf.applier).__name__ == "Ec2Applier" and wf.provenance_target == "aws" and wf.provenance_path == "data/provenance.db"
    assert wf.stack.plans.sg_name == "example-app-sg" and wf.scm._writer is wf.stack.writer and type(wf.scm).__name__ == "GithubScm"


def test_the_baseline_file_can_be_a_copy_outside_git_named_in_the_environment(tmp_path, monkeypatch):
    from portal.factory import make_workflow
    from tests.unit.test_apply_aws import aws_env

    for name in ("TARGET", "AWS_REGION", "ALLOWED_VPC_IDS", "ALLOW_AWS_APPLY", "GITHUB_REPO", "GITHUB_TOKEN", "IG_AWS_VPC_ID", "IG_AWS_STACK", "IG_EC2_BASELINE_FILE"):
        monkeypatch.delenv(name, raising=False)
    mine = baseline_file(tmp_path, name="demo-app")
    wf = make_workflow(False, env_file=aws_env(tmp_path, IG_EC2_BASELINE_FILE=str(mine), ALLOWED_VPC_IDS=VPC), store_path=str(tmp_path / "p.db"), bindings_path=str(tmp_path / "b.db"))
    assert wf.stack.plans.sg_name == "demo-app-sg" and wf.stack.plans.vpc_id == VPC
    with pytest.raises(ConfigError):  # the file's VPC must still be on ALLOWED_VPC_IDS
        make_workflow(False, env_file=aws_env(tmp_path, IG_EC2_BASELINE_FILE=str(mine), ALLOWED_VPC_IDS="vpc-0aaaaaaaaaaaaaaaa"), store_path=str(tmp_path / "p.db"))
