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
7. the matcher is run once more by itself on the saved plan JSON;
8. the plan file is hashed again and must not have changed since step 3.
"""

from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.gate import gate
from intentguard.intent import parse_intent_json
from intentguard.matchers.sg_port import match_sg_port
from intentguard.target import AWS, TargetSettings, vpc_allowed

ALLOWED_TYPES = frozenset({"aws_security_group", "aws_vpc_security_group_ingress_rule"})
SG = "aws_security_group"

PLAN_NOT_OBJECT = "PLAN_NOT_OBJECT"
PLAN_EMPTY = "PLAN_EMPTY"
PLAN_DESTROY_OR_REPLACE = "PLAN_DESTROY_OR_REPLACE"
PLAN_OPEN_TO_WORLD = "PLAN_OPEN_TO_WORLD"
PLAN_UNEXPECTED_TYPE = "PLAN_UNEXPECTED_TYPE"
PLAN_VPC_NOT_ALLOWED = "PLAN_VPC_NOT_ALLOWED"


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


def authorize_baseline(
    settings: TargetSettings, workdir: str | Path, plan_file: str, *, runner: Callable[..., Any] = subprocess.run, **kw: Any,
) -> tr.ApplyPermit:  # fmt: skip
    """The permit for the one-time baseline (create the empty security group). A person starts this, not a ticket."""
    first_hash = _precheck(settings, workdir, plan_file)
    try:
        plan_json = tr.show_json(settings, workdir, plan_file, runner=runner, **kw)
        tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})
    except ConfigError:
        raise ApplyRefused(["APPLY_PLAN_UNREADABLE_OR_IDENTITY"]) from None
    problems = baseline_problems(plan_json, settings)
    if problems:
        raise ApplyRefused(problems)
    return _permit(workdir, plan_file, first_hash)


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
        matched = match_sg_port(intent, plan_json)
    except Exception:  # noqa: BLE001 - fail closed
        raise ApplyRefused(["APPLY_MATCHER_ERROR"]) from None
    if not matched.ok:
        raise ApplyRefused(["APPLY_MATCHER_BLOCKED"])
    return _permit(workdir, plan_file, first_hash)
