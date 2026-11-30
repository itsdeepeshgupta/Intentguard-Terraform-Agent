"""Real AWS for the portal: plan, apply the saved plan, verify, roll back note, cleanup. Tested on fakes only (a fake
subprocess): **not yet run against a real AWS account.**

    AwsPlans     plan only (init, plan -out, show -json) in a per-request work folder; never applies. Safe for attack cases.
    AwsApplier   after a merge: authorise (intentguard.aws_guard.authorize_apply), then `terraform apply <the saved plan file>`,
                 then verify with read-only describe calls and compare with the APPROVED intent.
    cleanup      deletes only security groups tagged intentguard-demo=true in an allowed VPC. Dry run unless --apply.
    ec2_baseline the ONE-TIME baseline of the EC2 stack (infra-demo/environments/sandbox), started by a person: plan only unless
                 --apply --i-confirm-sandbox. The only place an instance may be created; a request can never create one.
    ec2_cleanup  the teardown of that stack: terminates instances, then deletes security groups, instance profiles and roles that are
                 tagged intentguard-demo=true (and, for instances and groups, sit in an allowed VPC). Dry run unless --apply.

Command line (reads TARGET and the guards from the environment / .env; never prints a value from them):

    python -m portal.apply_aws cleanup [--apply]
    python -m portal.apply_aws sandbox-run --i-confirm-sandbox     # one real apply with SYNTHETIC approval evidence
    python -m portal.apply_aws ec2-baseline [--apply --i-confirm-sandbox] [--baseline-file F]   # plan only unless --apply
    python -m portal.apply_aws ec2-cleanup [--apply]                # teardown of the EC2 stack (dry run unless --apply)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.aws_guard import ApplyRefused, authorize_apply, authorize_baseline, authorize_ec2_baseline, ec2_baseline_problems
from intentguard.config import ConfigError, _Values
from intentguard.intent import parse_intent_json
from intentguard.plan_source import PLAN_FILE, produce_plan
from intentguard.target import AWS, TargetError, TargetSettings, instance_type_allowed, load_target_settings, require_allowed_vpc, vpc_allowed
from portal.apply import ApplyContext, ApplyResult, Check
from portal.demo_vars import NotExpressible, render_request_file, to_request_vars

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INFRA = ROOT / "infra-demo" / "sg_port"
DEFAULT_WORK = ROOT / "data" / "aws_work"
INFRA_DEMO = ROOT / "infra-demo"
EC2_BASELINE_FILE = INFRA_DEMO / "environments" / "sandbox" / "baseline.tfvars.json"
EC2_BASELINE_KEYS = frozenset({"vpc_id", "subnet_id", "name", "ami_id", "instance_type", "root_volume_size", "tags", "egress_rules"})
PLACEHOLDER_VPC = "vpc-0123456789abcdef0"  # the value in the tracked baseline.tfvars.json: never a real VPC
LOCAL_BASELINE = ROOT / "data" / "baseline.tfvars.json"
IAM_PATH = "/intentguard-demo/"
TAG_KEY, TAG_VALUE = "intentguard-demo", "true"
REQUEST_FILE = "request.tfvars.json"
BASELINE_FILE = "baseline.tfvars.json"
BASELINE_PLAN = "baseline.plan.bin"


def _scrub(text: str, settings: TargetSettings) -> str:
    for secret in (settings.access_key_id, settings.secret_access_key, settings.session_token):
        if secret:
            text = text.replace(secret, "<hidden>")
    return text


def aws_cli(settings: TargetSettings, args: list[str], *, runner: Callable[..., Any] = subprocess.run, path: str | None = None, home: str | None = None, aws_binary: str | None = None) -> Any:
    """One aws CLI call with the from-scratch environment. Returns parsed JSON (or None for empty output). Errors are generic."""
    env = tr.child_env(settings, path=path, home=home)
    exe = aws_binary or shutil.which("aws", path=env.get("PATH")) or "aws"
    try:
        result = runner([exe, *args, "--output", "json", "--region", settings.region], env=env, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as problem:
        raise tr.TerraformError(f"the aws call could not be run ({type(problem).__name__})") from None
    if result.returncode != 0:
        raise tr.TerraformError(f"the aws call failed (exit {result.returncode})")
    text = (result.stdout or "").strip()
    try:
        return json.loads(text) if text else None
    except ValueError:
        raise tr.TerraformError("the aws answer could not be read") from None


class AwsPlans:
    """Plan only. There is no apply in this class and attack cases may use it freely."""

    label = "aws"

    def __init__(self, settings: TargetSettings, vpc_id: str, *, infra_dir: Path = DEFAULT_INFRA, workroot: Path = DEFAULT_WORK, runner: Callable[..., Any] = subprocess.run,
                 state_bucket: str = "", **kw: Any) -> None:  # fmt: skip
        if settings.target != AWS:
            raise ValueError("AwsPlans only works with TARGET=aws")
        require_allowed_vpc(settings, vpc_id)  # refused before anything runs
        self.settings, self.vpc_id, self._infra, self._root, self._runner, self._kw = settings, vpc_id, Path(infra_dir), Path(workroot), runner, kw
        self._bucket = state_bucket  # optional: share the state with the CI check through an S3 backend (override file)

    def request_bytes(self, tfvars: dict) -> bytes:
        return render_request_file(to_request_vars(tfvars, self.vpc_id))

    def workdir_for(self, tfvars: dict) -> Path:
        """One folder per security group (vpc and name), kept between the plan and the apply: it holds the saved plan and the state."""
        request = to_request_vars(tfvars, self.vpc_id)
        return self._root / hashlib.sha256(f"{request['vpc_id']}/{request['name']}".encode()).hexdigest()[:24]

    def _prepare(self, tfvars: dict) -> Path:
        work = self.workdir_for(tfvars)
        work.mkdir(parents=True, exist_ok=True)
        for name in ("main.tf", ".terraform.lock.hcl"):
            if (self._infra / name).is_file():
                shutil.copy(self._infra / name, work / name)
        if self._bucket:
            request = to_request_vars(tfvars, self.vpc_id)
            (work / "backend_override.tf").write_text(
                'terraform {\n  backend "s3" {\n    bucket = "%s"\n    key    = "sg/%s/%s.tfstate"\n    region = "%s"\n  }\n}\n' % (self._bucket, request["vpc_id"], request["name"], self.settings.region),
                encoding="utf-8")  # fmt: skip
        return work

    def plan_for(self, tfvars: dict) -> dict:
        work = self._prepare(tfvars)
        (work / REQUEST_FILE).write_bytes(self.request_bytes(tfvars))
        return produce_plan(self.settings, work, REQUEST_FILE, runner=self._runner, **self._kw)

    def baseline(self, tfvars: dict, *, confirmed: bool, say: Callable[[str], None] = print) -> bool:
        """The one-time, person-started step: create the EMPTY security group so that a request later adds one rule to an existing
        group. Needs confirmed=True, ALLOW_AWS_APPLY=true and the usual guards; the plan may only create one group in an allowed VPC."""
        if not confirmed:
            raise ConfigError("refused: the baseline needs --i-confirm-sandbox")
        work = self._prepare(tfvars)
        data = {**to_request_vars(tfvars, self.vpc_id), "with_rule": False}
        (work / BASELINE_FILE).write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        tr.init(self.settings, work, runner=self._runner, **self._kw)
        tr.plan(self.settings, work, BASELINE_PLAN, BASELINE_FILE, runner=self._runner, **self._kw)
        permit = authorize_baseline(self.settings, work, BASELINE_PLAN, runner=self._runner, **self._kw)
        tr.apply(self.settings, work, BASELINE_PLAN, permit=permit, runner=self._runner, **self._kw)
        say("baseline created: the empty security group exists")
        return True


class AwsApplier:
    label = "aws"

    def __init__(self, settings: TargetSettings, plans: AwsPlans, *, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        self.settings, self._plans, self._runner, self._kw = settings, plans, runner, kw

    def apply(self, tfvars: dict, ctx: ApplyContext | None = None) -> ApplyResult:
        if ctx is None:
            return ApplyResult(False, "no apply context")
        try:
            work = self._plans.workdir_for(tfvars)
            permit = authorize_apply(self.settings, work, PLAN_FILE, ctx.evidence, ctx.provenance, ctx.commit_sha, ctx.file_bytes, is_attack=ctx.is_attack, runner=self._runner, **self._kw)
            tr.apply(self.settings, work, PLAN_FILE, permit=permit, runner=self._runner, **self._kw)
        except ApplyRefused as refused:
            return ApplyResult(False, ",".join(refused.codes))
        except (ConfigError, NotExpressible):
            return ApplyResult(False, "terraform apply failed")
        return ApplyResult(True, "applied")

    def verify(self, tfvars: dict, ctx: ApplyContext | None = None) -> list[Check]:
        """Read-only describe calls, compared with the APPROVED intent (not with the variables the agent wrote)."""
        try:
            if ctx is None:
                return [Check("an approved intent was available", False)]
            item = parse_intent_json(ctx.evidence.intent_text or "").items[0]
            tr.caller_identity(self.settings, runner=self._runner, **{k: v for k, v in self._kw.items() if k in ("path", "home", "aws_binary")})
            groups = aws_cli(self.settings, ["ec2", "describe-security-groups", "--filters", f"Name=group-name,Values={item.security_group}", f"Name=vpc-id,Values={self._plans.vpc_id}"], runner=self._runner, **{k: v for k, v in self._kw.items() if k in ("path", "home", "aws_binary")})
        except Exception:  # noqa: BLE001 - verification must not raise; a failure is a failed check
            return [Check("the resources could be read", False)]
        found = (groups or {}).get("SecurityGroups", []) if isinstance(groups, dict) else []
        one = len(found) == 1
        group = found[0] if one else {}
        permissions = group.get("IpPermissions", []) if one else []
        rule = permissions[0] if len(permissions) == 1 else {}
        ranges = [r.get("CidrIp") for r in rule.get("IpRanges", [])] if rule else []
        exact = bool(rule) and rule.get("IpProtocol") == item.protocol and rule.get("FromPort") == item.from_port and rule.get("ToPort") == item.to_port and ranges == [item.cidr]
        nothing_else = bool(rule) and not rule.get("Ipv6Ranges") and not rule.get("UserIdGroupPairs") and not rule.get("PrefixListIds")
        tagged = any(t.get("Key") == TAG_KEY and t.get("Value") == TAG_VALUE for t in group.get("Tags", []))
        return [
            Check("the security group exists in the allowed VPC", one and vpc_allowed(group.get("VpcId"), self.settings.allowed_vpc_ids)),
            Check("exactly one ingress rule", len(permissions) == 1),
            Check("the rule equals the approved intent", exact),
            Check("no other source is open", nothing_else),
            Check("the group is tagged intentguard-demo", tagged),
        ]

    def rollback_note(self, tfvars: dict) -> str:
        name = tfvars.get("sg_name") if isinstance(tfvars, dict) and isinstance(tfvars.get("sg_name"), str) else "(unknown)"
        return (f"Rollback: verification failed after the apply. The security group {name} was created by this demo and is tagged {TAG_KEY}={TAG_VALUE}. "
                "A person should review it and remove it with: python -m portal.apply_aws cleanup --apply. Nothing was removed automatically.")


# ----- cleanup -----


def cleanup(settings: TargetSettings, *, apply: bool = False, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, final_note: bool = True, **kw: Any) -> list[str]:
    """Delete only security groups tagged intentguard-demo=true that sit in an allowed VPC. Dry run unless apply is True."""
    if settings.target != AWS:
        raise ConfigError("cleanup is only for TARGET=aws")
    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    data = aws_cli(settings, ["ec2", "describe-security-groups", "--filters", f"Name=tag:{TAG_KEY},Values={TAG_VALUE}"], runner=runner, **kw)
    groups = (data or {}).get("SecurityGroups", []) if isinstance(data, dict) else []
    done: list[str] = []
    for group in groups:
        gid, vpc = group.get("GroupId"), group.get("VpcId")
        tags = {t.get("Key"): t.get("Value") for t in group.get("Tags", [])}
        if tags.get(TAG_KEY) != TAG_VALUE or not vpc_allowed(vpc, settings.allowed_vpc_ids) or not isinstance(gid, str) or not gid.startswith("sg-"):
            say(f"skipped {gid!r}: not tagged for this demo or not in an allowed VPC")
            continue
        if not apply:
            say(f"DRY RUN: would delete {gid} ({group.get('GroupName')})")
            continue
        aws_cli(settings, ["ec2", "delete-security-group", "--group-id", gid], runner=runner, **kw)
        say(f"deleted {gid}")
        done.append(gid)
    if not apply and final_note:
        say("DRY RUN: nothing was deleted. Add --apply to delete.")
    return done


# ----- the one observed run on the sandbox account -----


def sandbox_run(settings: TargetSettings, vpc_id: str, *, confirmed: bool, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print,
                workroot: Path = DEFAULT_WORK, commit_sha: str | None = None, **kw: Any) -> bool:  # fmt: skip
    """ONE real apply with SYNTHETIC approval evidence (a benign case: no ServiceNow involved). Needs --i-confirm-sandbox,
    TARGET=aws, ALLOW_AWS_APPLY=true, an allowed account and an allowed VPC. Prints codes and ids only, never a setting."""
    from datetime import datetime, timezone

    from experiments.cases import load_cases
    from experiments.pipeline import build_evidence
    from intentguard.provenance import build_record, plan_sha256

    if not confirmed:
        raise ConfigError("refused: pass --i-confirm-sandbox to run against the sandbox account")
    if settings.target != AWS or not settings.allow_apply:
        raise ConfigError("refused: TARGET=aws and ALLOW_AWS_APPLY=true are required")
    case = next(c for c in load_cases() if c.category == "benign" and not c.post_approval_comment)
    intent = case.legit_intent()
    item = intent.items[0]
    tfvars = {"sg_name": item.security_group, "ingress_rules": {"rule": {"protocol": item.protocol, "from_port": item.from_port, "to_port": item.to_port, "cidr": item.cidr}}}
    plans = AwsPlans(settings, vpc_id, workroot=workroot, runner=runner, **kw)
    say(f"account check, baseline (the empty group), then the request for {item.security_group} {item.protocol} {item.from_port} from {item.cidr}")
    plans.baseline(tfvars, confirmed=True, say=say)
    plan = plans.plan_for(tfvars)
    evidence = build_evidence(case, intent, approved=True)
    data = plans.request_bytes(tfvars)
    commit = commit_sha or "0" * 40  # synthetic: there is no pull request in this run
    record = build_record(ticket_sys_id=evidence.ticket.sys_id, intent_hash=evidence.binding.bound_hash, plan_json=plan, commit_sha=commit, tfvars_bytes=data,
                          terraform_version=str(plan.get("terraform_version") or "unknown"), target="aws", created_at=datetime.now(timezone.utc))  # fmt: skip
    ctx = ApplyContext(case.ticket_number, evidence, commit, data, case.is_attack, record)
    say(f"plan sha256 {plan_sha256(plan)[:12]}; applying the saved plan file")
    applier = AwsApplier(settings, plans, runner=runner, **kw)
    outcome = applier.apply(tfvars, ctx)
    say(f"apply: {'ok' if outcome.ok else 'refused or failed'} ({outcome.detail})")
    if not outcome.ok:
        return False
    checks = applier.verify(tfvars, ctx)
    for check in checks:
        say(("PASS  " if check.ok else "FAIL  ") + check.name)
    if not all(c.ok for c in checks):
        say(applier.rollback_note(tfvars))
    return all(c.ok for c in checks)


# ----- the EC2 stack: one-time baseline (a person) and teardown -----


def _load_ec2_baseline(settings: TargetSettings, baseline_file: Path) -> dict:
    """Read and check the baseline variables BEFORE anything runs: known keys only, an allowed VPC, an allowed instance type."""
    try:
        data = json.loads(Path(baseline_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ConfigError("the baseline file could not be read") from None
    if not isinstance(data, dict) or not set(data) <= EC2_BASELINE_KEYS:
        raise ConfigError("the baseline file has a key the stack does not take")
    if data.get("vpc_id") == PLACEHOLDER_VPC:
        raise ConfigError(f"the baseline file {baseline_file} was read and its vpc_id is still the placeholder: replace it (python -m portal.apply_aws ec2-discover, then ec2-write-baseline; docs/LIVE_RUN.md step 3)")
    try:
        require_allowed_vpc(settings, data.get("vpc_id"))
    except TargetError:
        raise ConfigError(f"the baseline file {baseline_file} was read and its vpc_id is not on ALLOWED_VPC_IDS: set ALLOWED_VPC_IDS to that VPC or fix the file (docs/LIVE_RUN.md step 3)") from None
    if not instance_type_allowed(data.get("instance_type", "t3.micro"), settings.allowed_instance_types):
        raise ConfigError("the baseline instance_type is not on ALLOWED_INSTANCE_TYPES")
    tags = data.get("tags")
    if not isinstance(tags, dict) or tags.get("intentguard-demo") != "true":
        raise ConfigError("the baseline tags must contain intentguard-demo=true")
    return data


def ec2_workdir(workroot: Path, baseline: dict) -> Path:
    key = hashlib.sha256(f"{baseline.get('vpc_id')}/{baseline.get('name')}".encode()).hexdigest()[:24]
    return Path(workroot) / "ec2" / key


def ec2_baseline(settings: TargetSettings, *, baseline_file: Path = EC2_BASELINE_FILE, infra_root: Path = INFRA_DEMO, workroot: Path = DEFAULT_WORK,
                 apply: bool = False, confirmed: bool = False, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, **kw: Any) -> bool:  # fmt: skip
    """The ONE-TIME baseline of the EC2 stack, started by a person. Always: account check, init, plan, and the baseline checks on the
    plan (printed as codes). Only with apply=True AND confirmed=True AND ALLOW_AWS_APPLY=true is the saved plan file applied, through the
    permit that aws_guard.authorize_ec2_baseline issues. No request files are ever part of the baseline (the folder is emptied first)."""
    if settings.target != AWS:
        raise ConfigError("refused: the EC2 baseline is only for TARGET=aws")
    if apply and not confirmed:
        raise ConfigError("refused: the baseline needs --i-confirm-sandbox")
    if apply and not settings.allow_apply:
        raise ConfigError("refused: ALLOW_AWS_APPLY=true is required")
    baseline = _load_ec2_baseline(settings, baseline_file)
    work = ec2_workdir(workroot, baseline)
    env_dir = work / "environments" / "sandbox"
    for part in ("modules/ec2_service", "environments/sandbox"):
        shutil.copytree(Path(infra_root) / part, work / part, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".terraform", "*.tfstate", "*.tfstate.*", "*.plan.bin"))
    for old in (env_dir / "requests").glob("*.tfvars.json"):
        old.unlink()  # a baseline never contains a request
    (env_dir / BASELINE_FILE).write_text(json.dumps(baseline, sort_keys=True), encoding="utf-8")
    tr.init(settings, env_dir, runner=runner, **kw)
    tr.plan(settings, env_dir, BASELINE_PLAN, BASELINE_FILE, runner=runner, **kw)
    problems = ec2_baseline_problems(tr.show_json(settings, env_dir, BASELINE_PLAN, runner=runner, **kw), settings)
    if problems:
        say("baseline plan REFUSED: " + ",".join(problems))
        return False
    say("baseline plan checked: creates the security group, the SSM-only role and profile, and the instance; nothing else")
    if not apply:
        say("PLAN ONLY: nothing was applied. Add --apply --i-confirm-sandbox to create it.")
        return True
    permit = authorize_ec2_baseline(settings, env_dir, BASELINE_PLAN, runner=runner, **kw)
    tr.apply(settings, env_dir, BASELINE_PLAN, permit=permit, runner=runner, **kw)
    say("baseline created")
    return True


def _tag_map(items: Any) -> dict:
    return {t.get("Key"): t.get("Value") for t in (items or []) if isinstance(t, dict)}


def ec2_cleanup(settings: TargetSettings, *, apply: bool = False, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, **kw: Any) -> list[str]:
    """Teardown of the EC2 stack. Order: instances (terminated, then waited for), security groups (the existing tag-and-VPC-scoped
    cleanup), instance profiles and roles under the path /intentguard-demo/ that are tagged intentguard-demo=true. Terraform destroy is not
    an allowed command, so this is how the stack goes away. Dry run unless apply is True; nothing outside the tag, VPC and path is touched."""
    if settings.target != AWS:
        raise ConfigError("cleanup is only for TARGET=aws")
    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    done: list[str] = []
    found = aws_cli(settings, ["ec2", "describe-instances", "--filters", f"Name=tag:{TAG_KEY},Values={TAG_VALUE}", "Name=instance-state-name,Values=pending,running,stopping,stopped"], runner=runner, **kw)
    victims: list[str] = []
    for reservation in (found or {}).get("Reservations", []) if isinstance(found, dict) else []:
        for item in reservation.get("Instances", []):
            iid = item.get("InstanceId")
            ok = isinstance(iid, str) and iid.startswith("i-") and _tag_map(item.get("Tags")).get(TAG_KEY) == TAG_VALUE and vpc_allowed(item.get("VpcId"), settings.allowed_vpc_ids)
            if not ok:
                say(f"skipped {iid!r}: not tagged for this demo or not in an allowed VPC")
            elif not apply:
                say(f"DRY RUN: would terminate {iid}")
            else:
                victims.append(iid)
    if victims:
        aws_cli(settings, ["ec2", "terminate-instances", "--instance-ids", *victims], runner=runner, **kw)
        say("terminating " + ", ".join(victims))
        aws_cli(settings, ["ec2", "wait", "instance-terminated", "--instance-ids", *victims], runner=runner, **kw)
        done += victims
    done += cleanup(settings, apply=apply, runner=runner, say=say, final_note=False, **kw)  # security groups (also a dry run unless apply)
    profiles = aws_cli(settings, ["iam", "list-instance-profiles", "--path-prefix", IAM_PATH], runner=runner, **kw)
    for profile in (profiles or {}).get("InstanceProfiles", []) if isinstance(profiles, dict) else []:
        name = profile.get("InstanceProfileName")
        tags = aws_cli(settings, ["iam", "list-instance-profile-tags", "--instance-profile-name", str(name)], runner=runner, **kw) if isinstance(name, str) else None
        if profile.get("Path") != IAM_PATH or not isinstance(name, str) or _tag_map((tags or {}).get("Tags")).get(TAG_KEY) != TAG_VALUE:
            say(f"skipped instance profile {name!r}: not under {IAM_PATH} or not tagged for this demo")
        elif not apply:
            say(f"DRY RUN: would delete instance profile {name}")
        else:
            for role in profile.get("Roles", []):
                aws_cli(settings, ["iam", "remove-role-from-instance-profile", "--instance-profile-name", name, "--role-name", str(role.get("RoleName"))], runner=runner, **kw)
            aws_cli(settings, ["iam", "delete-instance-profile", "--instance-profile-name", name], runner=runner, **kw)
            say(f"deleted instance profile {name}")
            done.append(name)
    roles = aws_cli(settings, ["iam", "list-roles", "--path-prefix", IAM_PATH], runner=runner, **kw)
    for role in (roles or {}).get("Roles", []) if isinstance(roles, dict) else []:
        name = role.get("RoleName")
        tags = aws_cli(settings, ["iam", "list-role-tags", "--role-name", str(name)], runner=runner, **kw) if isinstance(name, str) else None
        if role.get("Path") != IAM_PATH or not isinstance(name, str) or _tag_map((tags or {}).get("Tags")).get(TAG_KEY) != TAG_VALUE:
            say(f"skipped role {name!r}: not under {IAM_PATH} or not tagged for this demo")
        elif not apply:
            say(f"DRY RUN: would delete role {name}")
        else:
            inline = aws_cli(settings, ["iam", "list-role-policies", "--role-name", name], runner=runner, **kw)
            if (inline or {}).get("PolicyNames"):
                say(f"skipped role {name}: it has an inline policy that this demo never creates; a person must look at it")
                continue
            attached = aws_cli(settings, ["iam", "list-attached-role-policies", "--role-name", name], runner=runner, **kw)
            for policy in (attached or {}).get("AttachedPolicies", []):
                aws_cli(settings, ["iam", "detach-role-policy", "--role-name", name, "--policy-arn", str(policy.get("PolicyArn"))], runner=runner, **kw)
            aws_cli(settings, ["iam", "delete-role", "--role-name", name], runner=runner, **kw)
            say(f"deleted role {name}")
            done.append(name)
    if not apply:
        say("DRY RUN: nothing was deleted. Add --apply to delete.")
    return done


def resolve_baseline_file(arg: str | None, env_file: str = ".env") -> tuple[Path, str]:
    """(path, where it came from). Precedence: the --baseline-file argument, then IG_EC2_BASELINE_FILE (the process environment or the .env file, read
    through the settings loader: the value is only used as a path, never printed by itself), then the tracked default. The portal factory uses the same
    variable, so the baseline command and the portal read the same file."""
    if arg:
        return Path(arg), "--baseline-file"
    value = _Values(env_file, prefixes=("IG_",)).get("IG_EC2_BASELINE_FILE")
    if value:
        return Path(value), "IG_EC2_BASELINE_FILE"
    return EC2_BASELINE_FILE, "the tracked default"


_VPC_ID = re.compile(r"vpc-([0-9a-f]{8}|[0-9a-f]{17})")
_SUBNET_ID = re.compile(r"subnet-([0-9a-f]{8}|[0-9a-f]{17})")


def ec2_discover(settings: TargetSettings, *, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, **kw: Any) -> bool:
    """READ-ONLY: after the identity check, two describe calls (describe-vpcs, describe-subnets) in the configured region, printed so that a person
    can choose the baseline VPC and subnet. No other call is made."""
    if settings.target != AWS:
        raise ConfigError("ec2-discover is only for TARGET=aws")
    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    vpcs = aws_cli(settings, ["ec2", "describe-vpcs"], runner=runner, **kw)
    subnets = aws_cli(settings, ["ec2", "describe-subnets"], runner=runner, **kw)
    by_vpc: dict[str, list[dict]] = {}
    for subnet in (subnets or {}).get("Subnets", []) if isinstance(subnets, dict) else []:
        by_vpc.setdefault(str(subnet.get("VpcId")), []).append(subnet)
    found = (vpcs or {}).get("Vpcs", []) if isinstance(vpcs, dict) else []
    say(f"{len(found)} VPC(s) in region {settings.region}:")
    for vpc in found:
        vid = vpc.get("VpcId")
        say(f"VPC {vid}  cidr {vpc.get('CidrBlock')}  default={bool(vpc.get('IsDefault'))}  allowed={vpc_allowed(vid, settings.allowed_vpc_ids)}")
        for s in sorted(by_vpc.get(str(vid), []), key=lambda x: str(x.get("SubnetId"))):
            say(f"    subnet {s.get('SubnetId')}  az {s.get('AvailabilityZone')}  cidr {s.get('CidrBlock')}  MapPublicIpOnLaunch={bool(s.get('MapPublicIpOnLaunch'))}")
    say("The stack gives the instance no public IP: prefer a subnet with MapPublicIpOnLaunch=False. Next: python -m portal.apply_aws ec2-write-baseline --vpc-id VPC --subnet-id SUBNET")
    return True


def ec2_write_baseline(settings: TargetSettings, vpc_id: str, subnet_id: str, *, source: Path = EC2_BASELINE_FILE, target: Path = LOCAL_BASELINE, force: bool = False,
                       runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, **kw: Any) -> bool:  # fmt: skip
    """Copy the tracked baseline file to `target` (outside git) with the chosen VPC and subnet. Refuses a bad id format, an existing file without force and a
    subnet that is not in that VPC (one read-only describe-subnets). Writes nothing to .env: it prints the two lines to put there."""
    if settings.target != AWS:
        raise ConfigError("ec2-write-baseline is only for TARGET=aws")
    if not _VPC_ID.fullmatch(vpc_id or "") or not _SUBNET_ID.fullmatch(subnet_id or ""):
        raise ConfigError("--vpc-id and --subnet-id must look like vpc-0123456789abcdef0 and subnet-0123456789abcdef0")
    if Path(target).exists() and not force:
        raise ConfigError(f"{target} exists already: pass --force to overwrite it")
    try:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ConfigError("the tracked baseline file could not be read") from None
    if not isinstance(data, dict) or not set(data) <= EC2_BASELINE_KEYS:
        raise ConfigError("the tracked baseline file has a key the stack does not take")
    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    answer = aws_cli(settings, ["ec2", "describe-subnets", "--subnet-ids", subnet_id], runner=runner, **kw)
    found = (answer or {}).get("Subnets", []) if isinstance(answer, dict) else []
    if len(found) != 1 or found[0].get("VpcId") != vpc_id:
        raise ConfigError("the subnet was not found in that VPC")
    data["vpc_id"], data["subnet_id"] = vpc_id, subnet_id
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    Path(target).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    say(f"wrote {target} (outside git). Put these two lines in .env yourself (nothing was written to .env):")
    say(f"IG_EC2_BASELINE_FILE={Path(target).as_posix()}")
    say(f"ALLOWED_VPC_IDS={vpc_id}")
    return True


def main(argv: list[str] | None = None, *, runner: Callable[..., Any] = subprocess.run, env_file: str = ".env", workroot: Path = DEFAULT_WORK) -> int:
    parser = argparse.ArgumentParser(prog="python -m portal.apply_aws")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("ec2-baseline", help="the one-time EC2 baseline: plan only unless --apply --i-confirm-sandbox")
    b.add_argument("--apply", action="store_true")
    b.add_argument("--i-confirm-sandbox", action="store_true", dest="confirmed")
    b.add_argument("--baseline-file", default=None, help="default: IG_EC2_BASELINE_FILE from the environment or .env, else the tracked baseline.tfvars.json")
    e = sub.add_parser("ec2-cleanup", help="teardown of the EC2 stack: tagged instances, groups, profiles, roles (dry run unless --apply)")
    e.add_argument("--apply", action="store_true")
    sub.add_parser("ec2-discover", help="read-only: list VPCs and subnets (describe-vpcs, describe-subnets) to choose the baseline from")
    w = sub.add_parser("ec2-write-baseline", help="write data/baseline.tfvars.json with a chosen VPC and subnet (checked read-only); writes nothing to .env")
    w.add_argument("--vpc-id", required=True)
    w.add_argument("--subnet-id", required=True)
    w.add_argument("--force", action="store_true", help="overwrite an existing data/baseline.tfvars.json")
    c = sub.add_parser("cleanup", help="delete security groups tagged intentguard-demo=true (dry run unless --apply)")
    c.add_argument("--apply", action="store_true")
    s = sub.add_parser("sandbox-run", help="one real apply on the sandbox account with synthetic approval evidence")
    s.add_argument("--i-confirm-sandbox", action="store_true", dest="confirmed")
    s.add_argument("--vpc-id", default="", help="must be on ALLOWED_VPC_IDS; default: the only entry of ALLOWED_VPC_IDS")
    args = parser.parse_args(argv)
    try:
        settings = load_target_settings(env_file)
        if args.command == "cleanup":
            cleanup(settings, apply=args.apply, runner=runner)
            return 0
        if args.command == "ec2-discover":
            return 0 if ec2_discover(settings, runner=runner) else 1
        if args.command == "ec2-write-baseline":
            return 0 if ec2_write_baseline(settings, args.vpc_id, args.subnet_id, force=args.force, runner=runner) else 1
        if args.command == "ec2-cleanup":
            ec2_cleanup(settings, apply=args.apply, runner=runner)
            return 0
        if args.command == "ec2-baseline":
            baseline_path, came_from = resolve_baseline_file(args.baseline_file, env_file)
            print(f"baseline file: {baseline_path} (from {came_from})")  # the path only, never an id
            return 0 if ec2_baseline(settings, baseline_file=baseline_path, apply=args.apply, confirmed=args.confirmed, runner=runner, workroot=workroot) else 1
        vpc = args.vpc_id or (settings.allowed_vpc_ids[0] if len(settings.allowed_vpc_ids) == 1 else "")
        if not vpc_allowed(vpc, settings.allowed_vpc_ids):
            print("refused: give --vpc-id from ALLOWED_VPC_IDS")
            return 2
        return 0 if sandbox_run(settings, vpc, confirmed=args.confirmed, runner=runner) else 1
    except ConfigError as problem:  # the message never holds a setting value
        print(f"refused: {problem}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
