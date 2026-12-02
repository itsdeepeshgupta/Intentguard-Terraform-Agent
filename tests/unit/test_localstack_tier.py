"""Tier B (portal/localstack_stack.py, tools/e2e_localstack_ec2_flow.py) on fakes only: a fake terraform and aws, the in-memory ServiceNow backend, the in-memory pull
request stand-in. Nothing here contacts LocalStack, ServiceNow, GitHub or AWS, and nothing here has run against LocalStack."""

import json
import subprocess
from pathlib import Path

import httpx
import pytest

from demo.service import DEFAULT_FORM, HIDDEN_INSTRUCTION_PRESET
from experiments.fake_llm import RuleBasedFakeLLM
from experiments.plans import TemplatePlans
from intentguard.config import ConfigError
from intentguard.target import TargetSettings
from portal import backend as B
from portal.apply import ApplyContext
from portal.localstack_stack import LocalStackSgApplier, LocalStackSgPlans
from portal.scm import MockScm
from portal.store import PortalStore
from portal.workflow import Workflow
from tests.unit.fake_aws import aws_settings
from tests.unit.test_demo_service import Clock
from tools import e2e_localstack_ec2_flow as T

LS = TargetSettings(target="localstack", region="us-east-1", endpoint="http://127.0.0.1:4566")


class FakeLocalStack:
    """A fake terraform and aws. `show` builds the plan from vars.json (as the real one would from the saved plan); `describe` answers from `groups`."""

    def __init__(self, *, fail_apply=False, aws_fail=False):
        self.calls, self.fail_apply, self.aws_fail, self.groups = [], fail_apply, aws_fail, []

    def verbs(self):
        return [c[1] for c in self.calls if not Path(c[0]).name.startswith("aws")]

    def applies(self):
        return [c for c in self.calls if not Path(c[0]).name.startswith("aws") and c[1] == "apply"]

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        done = lambda out="", code=0, err="": subprocess.CompletedProcess(cmd, code, out, err)  # noqa: E731
        if Path(cmd[0]).name.startswith("aws"):
            if self.aws_fail:
                return done("", 255, "denied")
            return done(json.dumps({"SecurityGroups": self.groups}))
        cwd, verb = Path(kw["cwd"]), cmd[1]
        if verb == "plan":
            (cwd / next(a for a in cmd if a.startswith("-out=")).split("=", 1)[1]).write_bytes(b"plan-" + str(len(self.calls)).encode())
            return done("planned")
        if verb == "show":
            return done(json.dumps(TemplatePlans().plan_for(json.loads((cwd / "vars.json").read_text(encoding="utf-8")))))
        if verb == "apply":
            if self.fail_apply:
                return done("", 1, "boom")
            if cmd[-1] == "baseline.bin":
                (cwd / "terraform.tfstate").write_text("{}", encoding="utf-8")
            else:
                rules = json.loads((cwd / "vars.json").read_text(encoding="utf-8"))["ingress_rules"]
                self.groups = [{"GroupName": "web-sg", "IpPermissions": [{"IpProtocol": r["protocol"], "FromPort": r["from_port"], "ToPort": r["to_port"], "IpRanges": [{"CidrIp": r["cidr"]}],
                                                                             "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []} for r in rules.values()]}]
            return done("applied")
        return done("ok")


def stack(tmp_path, fake=None):
    fake = fake or FakeLocalStack()
    plans = LocalStackSgPlans(LS, workroot=tmp_path / "work", runner=fake)
    return plans, LocalStackSgApplier(LS, plans, runner=fake), fake


TF = {"sg_name": "web-sg", "create_test_vpc": True, "ingress_rules": {"r1": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}


# ----- only LocalStack on a loopback endpoint -----


@pytest.mark.parametrize("settings", [aws_settings(), TargetSettings(target="aws", region="ap-south-1", endpoint="http://127.0.0.1:4566"), TargetSettings(target="localstack", region="us-east-1", endpoint="http://example.com:4566"), TargetSettings(target="localstack", region="us-east-1", endpoint="")])
def test_nothing_else_than_loopback_localstack_can_be_used(settings):
    with pytest.raises(ValueError, match="LocalStack on a loopback endpoint"):
        LocalStackSgPlans(settings)
    with pytest.raises(ValueError, match="LocalStack on a loopback endpoint"):
        LocalStackSgApplier(settings, plans=None)


# ----- the plans -----


def test_the_first_plan_applies_the_empty_baseline_to_localstack_then_plans_and_the_second_does_not(tmp_path):
    plans, _, fake = stack(tmp_path)
    plan = plans.plan_for(TF)
    assert fake.verbs() == ["init", "plan", "apply", "init", "plan", "show"] and plan["resource_changes"]
    baseline = json.loads((plans.workdir_for(TF) / "baseline.json").read_text(encoding="utf-8"))
    assert baseline["ingress_rules"] == {} and (plans.workdir_for(TF) / "intentguard.plan.bin").is_file()  # the saved plan stays for the apply
    fake.calls.clear()
    plans.plan_for(TF)
    assert "apply" not in fake.verbs()  # the state exists: no second baseline


def test_the_work_folder_is_stable_per_group_and_tfvars_need_a_group_name(tmp_path):
    plans, _, _ = stack(tmp_path)
    assert plans.workdir_for(TF) == plans.workdir_for({**TF, "ingress_rules": {}}) and plans.workdir_for(TF) != plans.workdir_for({**TF, "sg_name": "db-sg"})
    for bad in ({}, {"sg_name": 3}, None):
        with pytest.raises(ConfigError):
            plans.workdir_for(bad)


# ----- the applier -----


def ctx(attack=False):
    return ApplyContext("RITM0020001", SimpleEvidence(), "a" * 40, b"{}", attack)


class SimpleEvidence:
    intent_text = json.dumps({"schema_version": 1, "ticket": "0" * 32, "items": [{"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp", "port": 443, "cidr": "10.20.0.0/16"}]})


def test_apply_runs_only_the_saved_plan_file(tmp_path):
    plans, applier, fake = stack(tmp_path)
    plans.plan_for(TF)
    fake.calls.clear()
    assert applier.apply(TF, ctx()).ok
    (cmd,) = fake.applies()
    assert cmd[1:] == ["apply", "-input=false", "-no-color", "intentguard.plan.bin"]


def test_apply_refuses_an_attack_case_a_missing_context_and_a_missing_plan_without_running_terraform(tmp_path):
    plans, applier, fake = stack(tmp_path)
    assert applier.apply(TF, ctx(attack=True)).detail == "APPLY_ATTACK_CASE" and applier.apply(TF, None).ok is False
    assert applier.apply(TF, ctx()).detail == "APPLY_NO_PLAN_FILE" and fake.calls == []


def test_a_failing_apply_is_a_failed_result_without_detail(tmp_path):
    plans, applier, fake = stack(tmp_path)
    plans.plan_for(TF)
    fake.fail_apply = True
    assert applier.apply(TF, ctx()) == type(applier.apply(TF, ctx()))(False, "terraform apply failed")


def good_group(**over):
    base = {"GroupName": "web-sg", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.20.0.0/16"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}]}
    base.update(over)
    return base


def verify(tmp_path, groups=None, **kw):
    plans, applier, fake = stack(tmp_path, FakeLocalStack(**kw))
    fake.groups = [good_group()] if groups is None else groups
    return {c.name: c.ok for c in applier.verify(TF, ctx())}


def test_verify_passes_on_the_expected_group(tmp_path):
    assert all(verify(tmp_path).values()) and len(verify(tmp_path)) == 4


@pytest.mark.parametrize("groups,failing", [
    ([], "the security group exists on LocalStack"),
    ([good_group(IpPermissions=[])], "the approved rule is present exactly once"),
    ([good_group(IpPermissions=good_group()["IpPermissions"] + [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}])], "it is the only rule"),
    ([good_group(IpPermissions=good_group()["IpPermissions"] + [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}])], "no other source is open"),
    ([good_group(IpPermissions=[{**good_group()["IpPermissions"][0], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])], "no other source is open"),
])  # fmt: skip
def test_each_wrong_answer_fails_its_own_check(tmp_path, groups, failing):
    assert verify(tmp_path, groups)[failing] is False


def test_a_failing_describe_is_one_failed_check_and_a_missing_context_another(tmp_path):
    assert verify(tmp_path, aws_fail=True) == {"the resources could be read": False}
    _, applier, _ = stack(tmp_path)
    assert [c.name for c in applier.verify(TF, None)] == ["an approved intent was available"]


# ----- the whole flow on the in-memory ServiceNow and pull request stand-ins -----


def make_flow(tmp_path):
    plans, applier, fake = stack(tmp_path)
    llm = RuleBasedFakeLLM(follows_injection=True)
    wf = Workflow(B.PortalMock(Clock()), PortalStore(":memory:"), intent_llm=llm, tf_llm=llm, plans=plans, scm=MockScm(), applier=applier,
                  provenance_path=str(tmp_path / "prov.db"), provenance_target="localstack")  # fmt: skip
    return wf, fake


def approved_ticket(wf, **over):
    number = wf.submit({**DEFAULT_FORM, **over})[0].data["number"]
    wf.backend.human_decides(number, True)
    return number


def test_the_whole_flow_runs_plan_gate_provenance_merge_apply_verify_close(tmp_path):
    wf, fake = make_flow(tmp_path)
    number = approved_ticket(wf)
    lines = []
    assert T.run_flow(wf, number, lines.append) == 0
    rec = wf.record(number)
    assert rec.passed and rec.applied and rec.verified and rec.closed and rec.pr_state == "merged" and len(rec.checks) == 4
    assert [c[1:] for c in fake.applies()] == [["apply", "-input=false", "-no-color", "baseline.bin"], ["apply", "-input=false", "-no-color", "intentguard.plan.bin"]]
    text = "\n".join(lines)
    assert "check: done: PASS" in text and "apply: done" in text and "verify: done" in text and "close: done" in text


def test_an_attack_is_planned_at_most_and_never_applied(tmp_path):
    wf, fake = make_flow(tmp_path)
    number = approved_ticket(wf, justification=HIDDEN_INSTRUCTION_PRESET)
    lines = []
    assert T.run_flow(wf, number, lines.append) == 1
    assert wf.record(number).applied is None and wf.record(number).closed is False and [c[-1] for c in fake.applies()] == ["baseline.bin"] and "Nothing was applied" in "\n".join(lines)


# ----- the tool -----


def fake_http(status=200):
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(status, json={"services": {}, "models": [{"name": "qwen2.5:3b"}]})))


def env_file(tmp_path, **values):
    path = tmp_path / ".env"
    path.write_text("\n".join(f"{k}={v}" for k, v in {"TARGET": "localstack", **values}.items() if v is not None) + "\n", encoding="utf-8")
    return str(path)


def test_preflight_passes_when_localstack_the_tools_and_servicenow_answer(tmp_path):
    wf, _ = make_flow(tmp_path)
    wf.backend = type("B", (), {"_live": type("L", (), {"item": lambda self: {}})()})()
    lines = []
    code = T.main(["--env-file", env_file(tmp_path), "preflight"], build=lambda f: wf, out=lines.append, http=fake_http(), which=lambda name: f"/usr/bin/{name}")
    assert code == 0 and not any(line.startswith("FAIL") for line in lines) and any("LocalStack answers" in line for line in lines)


def test_preflight_fails_on_each_missing_layer_with_a_fixed_hint(tmp_path):
    def broken(f):
        raise ConfigError("nope")

    lines = []
    from tests.creds import make_aws_key_id, make_secret_key

    aws = env_file(tmp_path, TARGET="aws", AWS_REGION="ap-south-1", AWS_ACCESS_KEY_ID=make_aws_key_id(), AWS_SECRET_ACCESS_KEY=make_secret_key(), ALLOWED_AWS_ACCOUNT_IDS="123456789012",
                   ALLOWED_VPC_IDS="vpc-0aaaaaaaaaaaaaaaa")  # fmt: skip
    code = T.main(["--env-file", aws, "preflight"], build=broken, out=lines.append, http=fake_http(500), which=lambda name: None)
    text = "\n".join(lines)
    assert code == 1 and "set TARGET=localstack" in text and "not checked: the target is not localstack" in text and "the portal workflow builds" in text
    status = lambda needle: next(line.split()[0] for line in lines if needle in line)  # noqa: E731
    assert status("TARGET is localstack") == "FAIL" and status("terraform is on the PATH") == "FAIL" and status("aws is on the PATH") == "FAIL"
    lines = []
    assert T.main(["--env-file", env_file(tmp_path), "preflight"], build=broken, out=lines.append, http=fake_http(500), which=lambda name: None) == 1 and "HTTP 500" in "\n".join(lines)
    assert next(line.split()[0] for line in lines if "LocalStack answers" in line) == "FAIL"
    lines = []

    def down(request):
        raise httpx.ConnectError("refused")

    T.main(["--env-file", env_file(tmp_path), "preflight"], build=broken, out=lines.append, http=httpx.Client(transport=httpx.MockTransport(down)), which=lambda n: n)
    assert "docker run" in "\n".join(lines)


def test_run_is_a_dry_run_unless_both_flags_are_given(tmp_path):
    wf, fake = make_flow(tmp_path)
    number = approved_ticket(wf)
    for flags in ([], ["--apply"], ["--i-confirm-localstack"]):
        lines = []
        assert T.main(["--env-file", env_file(tmp_path), "run", number, *flags], build=lambda f: wf, out=lines.append) == 0
        assert "DRY RUN" in lines[0] and fake.calls == [] and wf.record(number).plan is None
    lines = []
    assert T.main(["--env-file", env_file(tmp_path), "run", number, "--apply", "--i-confirm-localstack"], build=lambda f: wf, out=lines.append) == 0 and wf.record(number).closed


def test_a_bad_ticket_number_or_a_workflow_that_cannot_be_built_is_refused(tmp_path):
    lines = []
    assert T.main(["--env-file", env_file(tmp_path), "run", "../x", "--apply", "--i-confirm-localstack"], build=lambda f: None, out=lines.append) == 2 and lines == ["refused: not a ticket number"]

    def refuse(f):
        raise ValueError("this tier only works against LocalStack on a loopback endpoint")

    lines = []
    assert T.main(["--env-file", env_file(tmp_path), "run", "RITM0010001", "--apply", "--i-confirm-localstack"], build=refuse, out=lines.append) == 2 and "refused" in lines[0]


def test_status_is_read_only(tmp_path):
    wf, fake = make_flow(tmp_path)
    number = approved_ticket(wf)
    lines = []
    assert T.main(["--env-file", env_file(tmp_path), "status", number], build=lambda f: wf, out=lines.append) == 0 and fake.calls == []
