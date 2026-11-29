"""Real AWS for the portal: plan, apply the saved plan, verify, roll back note, cleanup. Tested on fakes only (a fake
subprocess): **not yet run against a real AWS account.**

    AwsPlans     plan only (init, plan -out, show -json) in a per-request work folder; never applies. Safe for attack cases.
    AwsApplier   after a merge: authorise (intentguard.aws_guard.authorize_apply), then `terraform apply <the saved plan file>`,
                 then verify with read-only describe calls and compare with the APPROVED intent.
    cleanup      deletes only security groups tagged intentguard-demo=true in an allowed VPC. Dry run unless --apply.

Command line (reads TARGET and the guards from the environment / .env; never prints a value from them):

    python -m portal.apply_aws cleanup [--apply]
    python -m portal.apply_aws sandbox-run --i-confirm-sandbox     # one real apply with SYNTHETIC approval evidence
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.aws_guard import ApplyRefused, authorize_apply, authorize_baseline
from intentguard.config import ConfigError
from intentguard.intent import parse_intent_json
from intentguard.plan_source import PLAN_FILE, produce_plan
from intentguard.target import AWS, TargetSettings, load_target_settings, require_allowed_vpc, vpc_allowed
from portal.apply import ApplyContext, ApplyResult, Check
from portal.demo_vars import NotExpressible, render_request_file, to_request_vars

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INFRA = ROOT / "infra-demo" / "sg_port"
DEFAULT_WORK = ROOT / "data" / "aws_work"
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


def cleanup(settings: TargetSettings, *, apply: bool = False, runner: Callable[..., Any] = subprocess.run, say: Callable[[str], None] = print, **kw: Any) -> list[str]:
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
    if not apply:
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


def main(argv: list[str] | None = None, *, runner: Callable[..., Any] = subprocess.run, env_file: str = ".env") -> int:
    parser = argparse.ArgumentParser(prog="python -m portal.apply_aws")
    sub = parser.add_subparsers(dest="command", required=True)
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
