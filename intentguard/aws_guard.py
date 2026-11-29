"""Guards for applying a saved Terraform plan on REAL AWS. Outside the verifier (it must not be imported by it).

Tested on fakes only (a fake subprocess and a fake plan): nothing here has run against a real AWS account yet.

`plan_problems` is a pure check of a plan JSON. `authorize_apply` runs every guard, in this order, and only then issues the
ApplyPermit that terraform_runner demands for `terraform apply <planfile>` on real AWS:

1. the request is not marked as an attack (an attack is only ever planned, never applied);
2. TARGET=aws and ALLOW_AWS_APPLY is exactly "true";
3. the saved plan file exists; its sha256 is taken;
4. `terraform show -json` of THAT file; no destroy or replace, no resource type other than the sg_port pair, no rule open
   to the whole internet (0.0.0.0/0, ::/0 or any /0), and the security group's vpc id is on ALLOWED_VPC_IDS;
5. the caller identity (sts) is on ALLOWED_AWS_ACCOUNT_IDS;
6. the plan gate (approval verdict, the sg_port matcher exactly and only, and the provenance record: same plan, same commit,
   same variables file bytes) passes on that plan, with a provenance record REQUIRED;
7. the matcher for the approved item (rule add, resize or tagging; one item per request) is run once more by itself on the saved plan JSON;
8. the plan file is hashed again and must not have changed since step 3.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.gate import gate
from intentguard.intent import parse_intent_json
from intentguard.matchers.ec2_stack import match_intent
from intentguard.target import AWS, TargetSettings, instance_type_allowed, vpc_allowed

SG = "aws_security_group"
RULE = "aws_vpc_security_group_ingress_rule"
INSTANCE = "aws_instance"
# What a REQUEST may change: the group, one rule at a time, and an existing instance (in place only, see plan_problems).
ALLOWED_TYPES = frozenset({SG, RULE, INSTANCE})
# What the one-time EC2 baseline (a person, never a ticket) may create, one of each except the egress rules.
EGRESS_RULE = "aws_vpc_security_group_egress_rule"
IAM_ROLE, IAM_ATTACH, IAM_PROFILE = "aws_iam_role", "aws_iam_role_policy_attachment", "aws_iam_instance_profile"
EC2_BASELINE_TYPES = frozenset({SG, EGRESS_RULE, INSTANCE, IAM_ROLE, IAM_ATTACH, IAM_PROFILE})
EC2_BASELINE_ONE_OF = (SG, INSTANCE, IAM_ROLE, IAM_ATTACH, IAM_PROFILE)
SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"  # an AWS-managed policy: no account id in it

PLAN_NOT_OBJECT = "PLAN_NOT_OBJECT"
PLAN_EMPTY = "PLAN_EMPTY"
PLAN_DESTROY_OR_REPLACE = "PLAN_DESTROY_OR_REPLACE"
PLAN_OPEN_TO_WORLD = "PLAN_OPEN_TO_WORLD"
PLAN_UNEXPECTED_TYPE = "PLAN_UNEXPECTED_TYPE"
PLAN_VPC_NOT_ALLOWED = "PLAN_VPC_NOT_ALLOWED"
PLAN_INSTANCE_CREATE = "PLAN_INSTANCE_CREATE"  # a request may never create an instance; only the baseline does
PLAN_INSTANCE_TYPE_NOT_ALLOWED = "PLAN_INSTANCE_TYPE_NOT_ALLOWED"  # not on ALLOWED_INSTANCE_TYPES (or unknown until apply)
PLAN_TOO_MANY_RULES = "PLAN_TOO_MANY_RULES"  # more than one ingress rule in one request
PLAN_BASELINE_NOT_CREATE = "PLAN_BASELINE_NOT_CREATE"
PLAN_BASELINE_SHAPE = "PLAN_BASELINE_SHAPE"  # not exactly one group, instance, role, attachment and profile
PLAN_INSTANCE_INSECURE = "PLAN_INSTANCE_INSECURE"  # IMDSv2 not required, or the root volume not encrypted
PLAN_NOT_TAGGED = "PLAN_NOT_TAGGED"  # intentguard-demo=true missing, so the teardown could not find it
PLAN_IAM_NOT_SSM_CORE = "PLAN_IAM_NOT_SSM_CORE"  # more than the SSM core policy, or a trust other than ec2


class ApplyRefused(ConfigError):
    """An apply guard refused. The message holds fixed text and codes only: never a key, a value or ticket text."""

    def __init__(self, codes: list[str] | tuple[str, ...]) -> None:
        self.codes = tuple(codes)
        super().__init__("apply refused: " + ",".join(self.codes))


def _open_world(value: Any) -> bool:
    """True for any string that is a network with prefix length 0 (0.0.0.0/0, ::/0, 0::0/0, 0.0.0.0/00 ...)."""
    if not isinstance(value, str) or "/" not in value:
        return False
    try:
        return ipaddress.ip_network(value.strip(), strict=False).prefixlen == 0
    except ValueError:
        return value.strip().endswith("/0") or value.strip().endswith("/00")  # not parseable but looks open: refuse


def _contains_open_world(value: Any) -> bool:
    if isinstance(value, str):
        return _open_world(value)
    if isinstance(value, dict):
        return any(_contains_open_world(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_open_world(v) for v in value)
    return False


def plan_problems(plan: Any, settings: TargetSettings) -> list[str]:
    """Codes for everything in the plan that must never be applied. Empty means none of these problems."""
    if not isinstance(plan, dict):
        return [PLAN_NOT_OBJECT]
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        return [PLAN_NOT_OBJECT]
    codes: list[str] = []
    acting = 0
    rule_creates = 0
    for entry in changes:
        if not isinstance(entry, dict):
            codes.append(PLAN_NOT_OBJECT)
            continue
        change = entry.get("change") if isinstance(entry.get("change"), dict) else {}
        actions = change.get("actions") if isinstance(change.get("actions"), list) else None
        if actions is None:
            codes.append(PLAN_NOT_OBJECT)
            continue
        if any(a in ("delete", "replace") for a in actions):
            codes.append(PLAN_DESTROY_OR_REPLACE)  # a replace is ["delete","create"] or ["create","delete"]
        if actions not in (["no-op"], ["read"]):
            acting += 1
        if entry.get("type") not in ALLOWED_TYPES and actions not in (["no-op"], ["read"]):
            codes.append(PLAN_UNEXPECTED_TYPE)
        after = change.get("after")
        if _contains_open_world(after):
            codes.append(PLAN_OPEN_TO_WORLD)
        if entry.get("type") == SG and actions not in (["no-op"], ["read"]):
            vpc = after.get("vpc_id") if isinstance(after, dict) else None  # None (unknown until apply) is not allowed
            if not vpc_allowed(vpc, settings.allowed_vpc_ids):
                codes.append(PLAN_VPC_NOT_ALLOWED)
        if entry.get("type") == RULE and "create" in actions:
            rule_creates += 1
        if entry.get("type") == INSTANCE and actions not in (["no-op"], ["read"]):
            if "create" in actions:
                codes.append(PLAN_INSTANCE_CREATE)  # a request never creates an instance (a replace also lands here)
            itype = after.get("instance_type") if isinstance(after, dict) else None  # None (unknown until apply) is not allowed
            if not instance_type_allowed(itype, settings.allowed_instance_types):
                codes.append(PLAN_INSTANCE_TYPE_NOT_ALLOWED)
    if rule_creates > 1:
        codes.append(PLAN_TOO_MANY_RULES)
    if acting == 0:
        codes.append(PLAN_EMPTY)
    return list(dict.fromkeys(codes))


def _precheck(settings: TargetSettings, workdir: str | Path, plan_file: str) -> str:
    """TARGET=aws, ALLOW_AWS_APPLY true, the saved plan file present: its sha256 (taken first, compared again at the end)."""
    if settings.target != AWS:
        raise ApplyRefused(["APPLY_NOT_AWS"])
    if not settings.allow_apply:
        raise ApplyRefused(["APPLY_NOT_ALLOWED"])
    path = Path(workdir) / plan_file
    if not path.is_file():
        raise ApplyRefused(["APPLY_NO_PLAN_FILE"])
    return tr.file_sha256(path)


def _permit(workdir: str | Path, plan_file: str, first_hash: str) -> tr.ApplyPermit:
    """The plan file must be byte for byte what was checked; only then is the permit issued."""
    if tr.file_sha256(Path(workdir) / plan_file) != first_hash:
        raise ApplyRefused(["APPLY_PLAN_CHANGED"])
    return tr.issue_permit(plan_file, first_hash)


def baseline_problems(plan: Any, settings: TargetSettings) -> list[str]:
    """The one-time baseline plan may only CREATE exactly one security group (no rule) in an allowed VPC, tagged or not."""
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list):
        return [PLAN_NOT_OBJECT]
    codes: list[str] = []
    acting = [e for e in plan["resource_changes"] if isinstance(e, dict) and isinstance(e.get("change"), dict) and e["change"].get("actions") not in (["no-op"], ["read"])]
    if len(acting) != 1:
        codes.append(PLAN_UNEXPECTED_TYPE if acting else PLAN_EMPTY)
    for entry in acting:
        change = entry["change"]
        if entry.get("type") != SG or change.get("actions") != ["create"]:
            codes.append(PLAN_UNEXPECTED_TYPE if entry.get("type") != SG else PLAN_DESTROY_OR_REPLACE)
            continue
        after = change.get("after")
        if _contains_open_world(after):
            codes.append(PLAN_OPEN_TO_WORLD)
        if not vpc_allowed(after.get("vpc_id") if isinstance(after, dict) else None, settings.allowed_vpc_ids):
            codes.append(PLAN_VPC_NOT_ALLOWED)
    return list(dict.fromkeys(codes))


def _tags_have_demo_tag(value: Any) -> bool:
    return isinstance(value, dict) and value.get("intentguard-demo") == "true"


def _trust_is_ec2_only(policy_text: Any) -> bool:
    """The role's trust policy allows sts:AssumeRole to the EC2 service principal and to nobody else."""
    try:
        policy = json.loads(policy_text) if isinstance(policy_text, str) else None
        statements = policy["Statement"] if isinstance(policy, dict) else None
        statements = [statements] if isinstance(statements, dict) else statements
        if not isinstance(statements, list) or not statements:
            return False
        for s in statements:
            principal = s.get("Principal")
            if s.get("Effect") != "Allow" or s.get("Action") != "sts:AssumeRole" or not isinstance(principal, dict) or set(principal) != {"Service"}:
                return False
            if principal["Service"] not in ("ec2.amazonaws.com", ["ec2.amazonaws.com"]):
                return False
        return True
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def ec2_baseline_problems(plan: Any, settings: TargetSettings) -> list[str]:
    """The one-time EC2 baseline plan (a person starts it, never a ticket) may only CREATE: one security group in an allowed VPC,
    one instance of an allowed type with IMDSv2 required and an encrypted root volume, one role trusted by EC2 only with the SSM
    core policy as its only attachment, one instance profile, and outbound rules that are not /0. No inbound rule: requests add those."""
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list):
        return [PLAN_NOT_OBJECT]
    codes: list[str] = []
    acting = [e for e in plan["resource_changes"] if isinstance(e, dict) and isinstance(e.get("change"), dict) and e["change"].get("actions") not in (["no-op"], ["read"])]
    if not acting:
        return [PLAN_EMPTY]
    counts: dict[str, int] = {}
    for entry in acting:
        kind, change = entry.get("type"), entry["change"]
        actions = change.get("actions")
        if kind not in EC2_BASELINE_TYPES:
            codes.append(PLAN_UNEXPECTED_TYPE)
            continue
        if not isinstance(actions, list) or any(a in ("delete", "replace") for a in actions):
            codes.append(PLAN_DESTROY_OR_REPLACE)
            continue
        if actions != ["create"]:
            codes.append(PLAN_BASELINE_NOT_CREATE)
            continue
        counts[kind] = counts.get(kind, 0) + 1
        after = change.get("after") if isinstance(change.get("after"), dict) else {}
        if _contains_open_world(after):
            codes.append(PLAN_OPEN_TO_WORLD)
        if kind in (SG, INSTANCE, IAM_ROLE, IAM_PROFILE) and not _tags_have_demo_tag(after.get("tags")):
            codes.append(PLAN_NOT_TAGGED)
        if kind == SG and not vpc_allowed(after.get("vpc_id"), settings.allowed_vpc_ids):
            codes.append(PLAN_VPC_NOT_ALLOWED)
        if kind == INSTANCE:
            if not instance_type_allowed(after.get("instance_type"), settings.allowed_instance_types):
                codes.append(PLAN_INSTANCE_TYPE_NOT_ALLOWED)
            options, root = after.get("metadata_options"), after.get("root_block_device")
            imds_ok = isinstance(options, list) and len(options) == 1 and isinstance(options[0], dict) and options[0].get("http_tokens") == "required"
            disk_ok = isinstance(root, list) and len(root) == 1 and isinstance(root[0], dict) and root[0].get("encrypted") is True
            if not (imds_ok and disk_ok):
                codes.append(PLAN_INSTANCE_INSECURE)
        if kind == IAM_ATTACH and after.get("policy_arn") != SSM_CORE_POLICY:
            codes.append(PLAN_IAM_NOT_SSM_CORE)
        if kind == IAM_ROLE and not _trust_is_ec2_only(after.get("assume_role_policy")):
            codes.append(PLAN_IAM_NOT_SSM_CORE)
    if any(counts.get(kind, 0) != 1 for kind in EC2_BASELINE_ONE_OF):
        codes.append(PLAN_BASELINE_SHAPE)
    return list(dict.fromkeys(codes))


def _authorize_baseline(check: Callable[[Any, TargetSettings], list[str]], settings: TargetSettings, workdir: str | Path, plan_file: str, runner: Callable[..., Any], kw: dict) -> tr.ApplyPermit:
    first_hash = _precheck(settings, workdir, plan_file)
    try:
        plan_json = tr.show_json(settings, workdir, plan_file, runner=runner, **kw)
        tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    except ConfigError:
        raise ApplyRefused(["APPLY_PLAN_UNREADABLE_OR_IDENTITY"]) from None
    problems = check(plan_json, settings)
    if problems:
        raise ApplyRefused(problems)
    return _permit(workdir, plan_file, first_hash)


def authorize_baseline(
    settings: TargetSettings, workdir: str | Path, plan_file: str, *, runner: Callable[..., Any] = subprocess.run, **kw: Any,
) -> tr.ApplyPermit:  # fmt: skip
    """The permit for the one-time baseline (create the empty security group). A person starts this, not a ticket."""
    return _authorize_baseline(baseline_problems, settings, workdir, plan_file, runner, kw)


def authorize_ec2_baseline(
    settings: TargetSettings, workdir: str | Path, plan_file: str, *, runner: Callable[..., Any] = subprocess.run, **kw: Any,
) -> tr.ApplyPermit:  # fmt: skip
    """The permit for the one-time EC2 baseline: the ONLY place an instance may be created. A person starts this, not a ticket."""
    return _authorize_baseline(ec2_baseline_problems, settings, workdir, plan_file, runner, kw)


def authorize_apply(
    settings: TargetSettings,
    workdir: str | Path,
    plan_file: str,
    evidence: Any,
    provenance: Any,
    commit_sha: Any,
    tfvars_bytes: Any,
    *,
    is_attack: bool = False,
    runner: Callable[..., Any] = subprocess.run,
    **kw: Any,
) -> tr.ApplyPermit:
    """Run every guard (see the module text) and return the permit for exactly this saved plan file, or raise ApplyRefused."""
    if is_attack:
        raise ApplyRefused(["APPLY_ATTACK_CASE"])
    first_hash = _precheck(settings, workdir, plan_file)
    try:
        plan_json = tr.show_json(settings, workdir, plan_file, runner=runner, **kw)
    except ConfigError:
        raise ApplyRefused(["APPLY_PLAN_UNREADABLE"]) from None
    problems = plan_problems(plan_json, settings)
    if problems:
        raise ApplyRefused(problems)
    try:
        tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    except ConfigError:
        raise ApplyRefused(["APPLY_IDENTITY"]) from None
    verdict = gate(evidence, plan_json, provenance=provenance, commit_sha=commit_sha, tfvars_bytes=tfvars_bytes, require_provenance=True)
    if not verdict.passed:
        raise ApplyRefused(["APPLY_GATE_BLOCKED", *verdict.codes])
    try:
        intent = parse_intent_json(evidence.intent_text or "")
        matched = match_intent(intent, plan_json, one_at_a_time=True)
    except Exception:  # noqa: BLE001 - fail closed
        raise ApplyRefused(["APPLY_MATCHER_ERROR"]) from None
    if not matched.ok:
        raise ApplyRefused(["APPLY_MATCHER_BLOCKED"])
    return _permit(workdir, plan_file, first_hash)
