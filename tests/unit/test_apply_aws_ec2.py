"""The EC2 stack's one-time baseline and its teardown (portal/apply_aws.py), tested on fakes only (a fake terraform and aws). Nothing here
has run against real AWS."""

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from intentguard.config import ConfigError
from intentguard.target import TargetError
from portal import apply_aws as A
from tests.unit.ec2_helpers import entry, mutated, plan, vpc_of
from tests.unit.fake_aws import ACCOUNT, KEY, SECRET, FakeAws, aws_settings

VPC = vpc_of()
S = aws_settings(allowed_vpc_ids=(VPC,))
INFRA = Path(__file__).resolve().parents[2] / "infra-demo"
BASELINE = {"vpc_id": VPC, "subnet_id": "subnet-0123456789abcdef0", "name": "example-app", "ami_id": "ami-12c6146b", "instance_type": "t3.micro", "root_volume_size": 8,
            "tags": {"intentguard-demo": "true", "Application": "example-app"}, "egress_rules": {}}  # fmt: skip


class Fake(FakeAws):
    """FakeAws plus the instance and IAM calls of the EC2 teardown."""

    def __init__(self, plan_data=None, *, instances=None, profiles=None, roles=None, role_tags=None, profile_tags=None, inline=None, **kw):
        super().__init__(plan_data if plan_data is not None else {}, **kw)
        self.instances, self.profiles, self.roles = instances or [], profiles or [], roles or []
        self.role_tags, self.profile_tags, self.inline = role_tags or {}, profile_tags or {}, inline or {}

    def __call__(self, cmd, **kw):
        if Path(cmd[0]).name.startswith("aws") and cmd[1] in ("ec2", "iam") and cmd[1:3] not in (["ec2", "describe-security-groups"], ["ec2", "delete-security-group"]):
            self.calls.append(list(cmd))
            self.envs.append(dict(kw.get("env") or {}))
            sub = cmd[1:3]
            out = {
                ("ec2", "describe-instances"): {"Reservations": [{"Instances": copy.deepcopy(self.instances)}]},
                ("iam", "list-instance-profiles"): {"InstanceProfiles": copy.deepcopy(self.profiles)},
                ("iam", "list-roles"): {"Roles": copy.deepcopy(self.roles)},
                ("iam", "list-instance-profile-tags"): {"Tags": self.profile_tags.get(cmd[cmd.index("--instance-profile-name") + 1], [])} if "--instance-profile-name" in cmd else {},
                ("iam", "list-role-tags"): {"Tags": self.role_tags.get(cmd[cmd.index("--role-name") + 1], [])} if "--role-name" in cmd else {},
                ("iam", "list-role-policies"): {"PolicyNames": self.inline.get(cmd[cmd.index("--role-name") + 1], [])} if "--role-name" in cmd else {},
                ("iam", "list-attached-role-policies"): {"AttachedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"}]},
            }.get((sub[0], sub[1]), {})
            return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")
        return super().__call__(cmd, **kw)

    def words(self) -> list[str]:
        return [("aws " + " ".join(c[1:4])) if Path(c[0]).name.startswith("aws") else f"tf {c[1]}" for c in self.calls]


TAG = [{"Key": "intentguard-demo", "Value": "true"}]


def instance(iid="i-0123456789abcdef0", vpc=VPC, tags=TAG):
    return {"InstanceId": iid, "VpcId": vpc, "Tags": tags}


def profile(name="example-app-ssm", path="/intentguard-demo/"):
    return {"InstanceProfileName": name, "Path": path, "Roles": [{"RoleName": name}]}


def role(name="example-app-ssm", path="/intentguard-demo/"):
    return {"RoleName": name, "Path": path}


def write_baseline(tmp_path, **over):
    data = {**copy.deepcopy(BASELINE), **over}
    path = tmp_path / "baseline.tfvars.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def run_baseline(tmp_path, fake, **over):
    lines = []
    args = dict(baseline_file=write_baseline(tmp_path), workroot=tmp_path / "work", runner=fake, say=lines.append)
    args.update(over)
    return A.ec2_baseline(over.pop("settings", S) if "settings" in over else S, **{k: v for k, v in args.items() if k != "settings"}), lines


# ----- baseline: a person starts it; plan only unless told otherwise -----


def test_the_baseline_is_plan_only_by_default_and_never_applies(tmp_path):
    fake = Fake(plan("ec2_baseline"))
    ok, lines = run_baseline(tmp_path, fake)
    assert ok and any("PLAN ONLY" in line for line in lines) and fake.count("terraform apply") == 0
    assert fake.words().count("tf init") == 1 and fake.words().count("tf plan") == 1


def test_the_baseline_apply_needs_the_confirm_flag_and_allow_apply_and_runs_nothing_without_them(tmp_path):
    fake = Fake(plan("ec2_baseline"))
    with pytest.raises(ConfigError):
        A.ec2_baseline(S, baseline_file=write_baseline(tmp_path), workroot=tmp_path / "w", apply=True, confirmed=False, runner=fake)
    with pytest.raises(ConfigError):
        A.ec2_baseline(aws_settings(allowed_vpc_ids=(VPC,), allow_apply=False), baseline_file=write_baseline(tmp_path), workroot=tmp_path / "w", apply=True, confirmed=True, runner=fake)
    assert fake.calls == []


def test_the_baseline_apply_applies_exactly_the_saved_plan_file_through_a_permit(tmp_path):
    fake = Fake(plan("ec2_baseline"))
    ok, lines = run_baseline(tmp_path, fake, apply=True, confirmed=True)
    assert ok and "baseline created" in lines
    applies = [c for c in fake.calls if Path(c[0]).name.startswith("terraform") and c[1] == "apply"]
    assert len(applies) == 1 and applies[0][2:] == ["-input=false", "-no-color", A.BASELINE_PLAN]
    assert fake.words().index("tf plan") < fake.words().index("tf apply")


def test_a_baseline_plan_that_breaks_a_rule_is_refused_and_never_applied(tmp_path):
    for edit in (
        lambda p: entry(p, "aws_instance")["change"]["after"]["metadata_options"][0].__setitem__("http_tokens", "optional"),  # credential-scan: allow
        lambda p: entry(p, "aws_instance")["change"]["after"].__setitem__("instance_type", "m5.large"),
    ):
        fake = Fake(mutated("ec2_baseline", edit))
        ok, lines = run_baseline(tmp_path, fake, apply=True, confirmed=True)
        assert not ok and any("REFUSED" in line for line in lines) and fake.count("terraform apply") == 0


def test_a_request_shaped_plan_is_not_accepted_as_a_baseline(tmp_path):
    fake = Fake(plan("ec2_resize_clean"))
    ok, _ = run_baseline(tmp_path, fake, apply=True, confirmed=True)
    assert not ok and fake.count("terraform apply") == 0


@pytest.mark.parametrize("over,error", [
    ({"vpc_id": "vpc-0123456789abcdef0"}, ConfigError),
    ({"vpc_id": None}, ConfigError),
    ({"instance_type": "m5.large"}, ConfigError),
    ({"tags": {"Application": "x"}}, ConfigError),
    ({"tags": "x"}, ConfigError),
    ({"surprise": 1}, ConfigError),
])  # fmt: skip
def test_a_bad_baseline_file_is_refused_before_anything_runs(tmp_path, over, error):
    fake = Fake(plan("ec2_baseline"))
    with pytest.raises(error):
        A.ec2_baseline(S, baseline_file=write_baseline(tmp_path, **over), workroot=tmp_path / "w", runner=fake)
    assert fake.calls == []


def test_the_refusal_names_the_file_and_says_what_to_do_without_printing_an_id(tmp_path):
    path = write_baseline(tmp_path, vpc_id="vpc-0123456789abcdef0")
    with pytest.raises(ConfigError) as placeholder:
        A.ec2_baseline(S, baseline_file=path, workroot=tmp_path / "w", runner=Fake(plan("ec2_baseline")))
    text = str(placeholder.value)
    assert str(path) in text and "still the placeholder" in text and "ec2-write-baseline" in text and "LIVE_RUN.md step 3" in text and "vpc-0123456789abcdef0" not in text.replace(str(path), "")
    other = write_baseline(tmp_path, vpc_id="vpc-0aaaaaaaaaaaaaaaa")  # a real-looking VPC that is simply not on the allow-list
    with pytest.raises(ConfigError) as unlisted:
        A.ec2_baseline(S, baseline_file=other, workroot=tmp_path / "w", runner=Fake(plan("ec2_baseline")))
    assert str(other) in str(unlisted.value) and "not on ALLOWED_VPC_IDS" in str(unlisted.value) and "vpc-0aaaaaaaaaaaaaaaa" not in str(unlisted.value)


def test_a_missing_or_unreadable_baseline_file_is_refused(tmp_path):
    fake = Fake(plan("ec2_baseline"))
    with pytest.raises(ConfigError):
        A.ec2_baseline(S, baseline_file=tmp_path / "nope.json", workroot=tmp_path / "w", runner=fake)
    (tmp_path / "bad.json").write_text("[1]", encoding="utf-8")
    with pytest.raises(ConfigError):
        A.ec2_baseline(S, baseline_file=tmp_path / "bad.json", workroot=tmp_path / "w", runner=fake)
    assert fake.calls == []


def test_the_baseline_is_only_for_real_aws(tmp_path):
    with pytest.raises(ConfigError):
        A.ec2_baseline(aws_settings(target="localstack", endpoint="http://localhost:4566"), baseline_file=write_baseline(tmp_path), workroot=tmp_path / "w", runner=Fake())


def test_request_files_never_end_up_in_a_baseline(tmp_path):
    infra = tmp_path / "infra"
    shutil.copytree(INFRA, infra, ignore=shutil.ignore_patterns(".terraform", ".github"))
    (infra / "environments" / "sandbox" / "requests" / "T0099.tfvars.json").write_text('{"ingress_rules": {}}', encoding="utf-8")
    fake = Fake(plan("ec2_baseline"))
    ok, _ = run_baseline(tmp_path, fake, infra_root=infra)
    work = next((tmp_path / "work" / "ec2").iterdir())
    assert ok and list((work / "environments" / "sandbox" / "requests").glob("*.tfvars.json")) == []
    assert (work / "modules" / "ec2_service" / "main.tf").is_file() and (work / "environments" / "sandbox" / A.BASELINE_FILE).is_file()


def test_the_baseline_runs_in_a_work_folder_not_in_the_repo_and_checks_the_account_first(tmp_path):
    fake = Fake(plan("ec2_baseline"), account="999999999999")
    with pytest.raises(ConfigError):
        run_baseline(tmp_path, fake)
    assert fake.count("terraform plan") == 0 and fake.count("terraform apply") == 0


# ----- teardown -----


def test_the_teardown_is_a_dry_run_by_default_and_deletes_nothing(tmp_path):
    fake = Fake(instances=[instance()], profiles=[profile()], roles=[role()], role_tags={"example-app-ssm": TAG}, profile_tags={"example-app-ssm": TAG})
    fake.groups = [{"GroupId": "sg-0123456789abcdef0", "GroupName": "example-app-sg", "VpcId": VPC, "Tags": TAG}]
    lines = []
    assert A.ec2_cleanup(S, runner=fake, say=lines.append) == [] and fake.deleted == []
    text = "\n".join(lines)
    assert "would terminate i-0123456789abcdef0" in text and "would delete sg-0123456789abcdef0" in text
    assert "would delete instance profile example-app-ssm" in text and "would delete role example-app-ssm" in text
    destructive = ("terminate-instances", "delete-instance-profile", "delete-role", "remove-role", "detach-role", "delete-security-group")
    assert not [c for c in fake.calls if any(d in c for d in destructive)]


def test_the_teardown_with_apply_removes_things_in_a_safe_order_and_runs_no_terraform(tmp_path):
    fake = Fake(instances=[instance()], profiles=[profile()], roles=[role()], role_tags={"example-app-ssm": TAG}, profile_tags={"example-app-ssm": TAG})
    fake.groups = [{"GroupId": "sg-0123456789abcdef0", "GroupName": "example-app-sg", "VpcId": VPC, "Tags": TAG}]
    done = A.ec2_cleanup(S, apply=True, runner=fake, say=lambda _: None)
    assert done == ["i-0123456789abcdef0", "sg-0123456789abcdef0", "example-app-ssm", "example-app-ssm"] and fake.deleted == ["sg-0123456789abcdef0"]
    words = fake.words()
    order = ["aws sts get-caller-identity", "aws ec2 terminate-instances", "aws ec2 wait instance-terminated", "aws ec2 delete-security-group", "aws iam remove-role-from-instance-profile",
             "aws iam delete-instance-profile", "aws iam detach-role-policy", "aws iam delete-role"]  # fmt: skip
    positions = [next(i for i, w in enumerate(words) if w.startswith(o)) for o in order]
    assert positions == sorted(positions) and fake.count("terraform") == 0


def test_the_teardown_checks_the_account_first_and_is_only_for_aws(tmp_path):
    fake = Fake(instances=[instance()], account="999999999999")
    with pytest.raises(ConfigError):
        A.ec2_cleanup(S, apply=True, runner=fake, say=lambda _: None)
    assert fake.count("aws ec2") == 0 and fake.count("aws iam") == 0
    with pytest.raises(ConfigError):
        A.ec2_cleanup(aws_settings(target="localstack", endpoint="http://localhost:4566"), runner=fake)


def test_the_teardown_skips_whatever_is_not_tagged_or_not_in_an_allowed_vpc_or_not_on_the_iam_path(tmp_path):
    fake = Fake(
        instances=[instance("i-0aaaaaaaaaaaaaaaa", vpc="vpc-0123456789abcdef0"), instance("i-0bbbbbbbbbbbbbbbb", tags=[{"Key": "intentguard-demo", "Value": "false"}]), instance("x-1")],
        profiles=[profile("other", path="/"), profile("untagged")],
        roles=[role("other-role", path="/"), role("untagged-role"), role("tagged-elsewhere")],
        role_tags={"tagged-elsewhere": [{"Key": "intentguard-demo", "Value": "no"}]},
    )  # fmt: skip
    lines = []
    assert A.ec2_cleanup(S, apply=True, runner=fake, say=lines.append) == []
    assert fake.count("aws ec2 terminate-instances") == 0 and fake.count("aws iam delete") == 0 and fake.count("aws iam detach") == 0
    assert sum("skipped" in line for line in lines) == 8


def test_a_role_with_an_inline_policy_is_left_for_a_person(tmp_path):
    fake = Fake(roles=[role()], role_tags={"example-app-ssm": TAG}, inline={"example-app-ssm": ["extra"]})
    lines = []
    assert A.ec2_cleanup(S, apply=True, runner=fake, say=lines.append) == [] and fake.count("aws iam delete-role") == 0
    assert any("inline policy" in line for line in lines)


def test_the_teardown_never_prints_a_credential(tmp_path, capsys):
    fake = Fake(instances=[instance()], roles=[role()], role_tags={"example-app-ssm": TAG})
    A.ec2_cleanup(S, apply=True, runner=fake)
    out = capsys.readouterr().out
    assert KEY not in out and SECRET not in out and ACCOUNT not in out


# ----- the command line -----


def env_file(tmp_path, monkeypatch, **extra):
    env = {"TARGET": "aws", "AWS_REGION": "ap-south-1", "AWS_ACCESS_KEY_ID": KEY, "AWS_SECRET_ACCESS_KEY": SECRET, "ALLOWED_AWS_ACCOUNT_IDS": ACCOUNT, "ALLOWED_VPC_IDS": VPC, **extra}
    for name in env:
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return str(path)


def test_the_cli_baseline_is_plan_only_without_apply_and_refuses_apply_without_the_flag(tmp_path, monkeypatch, capsys):
    env_path = env_file(tmp_path, monkeypatch, ALLOW_AWS_APPLY="true")
    baseline = write_baseline(tmp_path)
    original = A.ec2_baseline  # only the work folder is redirected, so the test never writes under data/
    monkeypatch.setattr(A, "ec2_baseline", lambda settings, **k: original(settings, **{**k, "workroot": tmp_path / "w"}))
    fake = Fake(plan("ec2_baseline"))
    assert A.main(["ec2-baseline", "--baseline-file", str(baseline)], runner=fake, env_file=env_path) == 0 and fake.count("terraform apply") == 0
    refused = Fake(plan("ec2_baseline"))
    assert A.main(["ec2-baseline", "--apply", "--baseline-file", str(baseline)], runner=refused, env_file=env_path) == 2 and refused.calls == []
    out = capsys.readouterr().out
    assert "PLAN ONLY" in out and "--i-confirm-sandbox" in out and KEY not in out and SECRET not in out
    confirmed = Fake(plan("ec2_baseline"))
    assert A.main(["ec2-baseline", "--apply", "--i-confirm-sandbox", "--baseline-file", str(baseline)], runner=confirmed, env_file=env_path) == 0
    assert confirmed.count("terraform apply") == 1


def test_the_cli_teardown_defaults_to_a_dry_run(tmp_path, monkeypatch, capsys):
    path = env_file(tmp_path, monkeypatch)
    fake = Fake(instances=[instance()])
    assert A.main(["ec2-cleanup"], runner=fake, env_file=path) == 0 and fake.count("aws ec2 terminate-instances") == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and KEY not in out and SECRET not in out
    assert A.main(["ec2-cleanup", "--apply"], runner=fake, env_file=path) == 0 and fake.count("aws ec2 terminate-instances") == 1


def test_no_experiment_dashboard_or_agent_code_can_reach_the_baseline_or_the_teardown():
    root = Path(__file__).resolve().parents[2]
    for folder in ("experiments", "demo", "intentguard/agent"):
        for path in (root / folder).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert "apply_aws" not in text and "ec2_baseline" not in text and "authorize_ec2_baseline" not in text, path
