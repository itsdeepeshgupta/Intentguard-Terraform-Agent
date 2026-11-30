"""The EC2 stack (infra-demo/environments/sandbox) driven by the portal, for ONE request type: add one inbound rule.

    Ec2RuleWriter   the agent's variables -> the request file environments/sandbox/requests/<TICKET>.tfvars.json (the only file a
                    request writes). Pure. It never repairs a value: what the agent wrote is what the plan will show.
    Ec2Plans        the REAL plan on the sandbox account, made from the bytes of the pull request, in the same work folder (and so with
                    the same local state) as the baseline and the apply. Refused unless the identity and VPC checks pass.
    Ec2Applier      authorise (every guard of intentguard.aws_guard.authorize_apply), apply the SAVED plan file through the permit, then
                    verify with read-only describe calls against the APPROVED intent.

Resize and tagging requests are matched by intentguard.matchers.ec2_stack and guarded by aws_guard, but they are not wired into this
flow: the writer refuses them (NotExpressible). Tested on fakes only (a fake terraform and aws): **not yet run against real AWS.**
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.aws_guard import ApplyRefused, authorize_apply
from intentguard.config import ConfigError
from intentguard.intent import parse_intent_json
from intentguard.intent.schema import SgPortItem
from intentguard.plan_source import PLAN_FILE, produce_plan
from intentguard.target import AWS, TargetSettings, instance_type_allowed, vpc_allowed
from portal.apply import ApplyContext, ApplyResult, Check
from portal.apply_aws import BASELINE_FILE, EC2_BASELINE_FILE, DEFAULT_WORK, TAG_KEY, TAG_VALUE, _load_ec2_baseline, _tag_map, aws_cli, ec2_workdir
from portal.demo_vars import NotExpressible

REQUEST_DIR = "environments/sandbox/requests"  # in the infrastructure repository, and (under the work folder) where terraform reads them
APPLIED_DIR = "applied"  # beside the environment: the request files whose rules the state already holds
_TICKET = re.compile(r"[A-Z]{3,5}[0-9]{5,9}")
_RULE_KEYS = frozenset({"port", "protocol", "cidr", "description"})
_LIVE_STATES = "pending,running,stopping,stopped"


def request_path(ticket: str) -> str:
    if not _TICKET.fullmatch(ticket):
        raise ValueError("not a ticket number")
    return f"{REQUEST_DIR}/{ticket}.tfvars.json"


def rule_id(ticket: str) -> str:
    """The rule id of a ticket: its number in lower case (it is a valid module rule id and unique per ticket)."""
    if not _TICKET.fullmatch(ticket):
        raise ValueError("not a ticket number")
    return ticket.lower()


class Ec2RuleWriter:
    """tfvars (as the Terraform agent wrote them for the older module) -> the request file of the EC2 stack. Rule add only."""

    def __init__(self, name: str) -> None:
        self.sg_name = f"{name}-sg"  # the group the module makes: "<name>-sg"

    def render(self, tfvars: dict, ticket: str) -> bytes:
        if not isinstance(tfvars, dict) or tfvars.get("sg_name") != self.sg_name:
            raise NotExpressible("the request names a security group that is not the one this stack manages")
        rules = tfvars.get("ingress_rules")
        if not isinstance(rules, dict) or len(rules) != 1:
            raise NotExpressible("one request adds exactly one inbound rule")
        rule = next(iter(rules.values()))
        if not isinstance(rule, dict) or not isinstance(rule.get("from_port"), int) or isinstance(rule.get("from_port"), bool) or rule.get("from_port") != rule.get("to_port"):
            raise NotExpressible("one request opens a single port, not a range")
        if rule.get("protocol") not in ("tcp", "udp") or not isinstance(rule.get("cidr"), str):
            raise NotExpressible("the stack takes tcp or udp and one IPv4 network")
        body = {"ingress_rules": {rule_id(ticket): {"port": rule["from_port"], "protocol": rule["protocol"], "cidr": rule["cidr"]}}}
        return (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8")

    def path(self, ticket: str) -> str:
        return request_path(ticket)


def declared_rules(files: list[bytes]) -> set[tuple[str, int, int, str]]:
    """(protocol, from, to, cidr) of every rule the given request files declare. Anything that is not a rule map is ignored here:
    terraform refuses such a file at plan time."""
    out: set[tuple[str, int, int, str]] = set()
    for raw in files:
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        rules = data.get("ingress_rules") if isinstance(data, dict) else None
        for rule in (rules or {}).values() if isinstance(rules, dict) else ():
            if isinstance(rule, dict) and set(rule) <= _RULE_KEYS and isinstance(rule.get("port"), int):
                out.add((str(rule.get("protocol")), rule["port"], rule["port"], str(rule.get("cidr"))))
    return out


class Ec2Plans:
    """The real plan of one request. One work folder holds the modules, the baseline variables, the state and the saved plan file, so
    the plan and the apply see the very same state. Only the baseline (a person) ever creates anything there."""

    label = "aws-ec2"

    def __init__(self, settings: TargetSettings, *, baseline_file: Path = EC2_BASELINE_FILE, workroot: Path = DEFAULT_WORK, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        if settings.target != AWS:
            raise ValueError("Ec2Plans only works with TARGET=aws")
        self.settings, self._runner, self._kw = settings, runner, kw
        self.baseline = _load_ec2_baseline(settings, Path(baseline_file))  # refused here: an unknown key, a VPC not on ALLOWED_VPC_IDS, a type not allowed
        self.name = str(self.baseline.get("name"))
        self.vpc_id = str(self.baseline["vpc_id"])
        self.sg_name = f"{self.name}-sg"
        self.root = ec2_workdir(Path(workroot), self.baseline)
        self.env_dir = self.root / "environments" / "sandbox"
        self.writer = Ec2RuleWriter(self.name)

    # ---- the work folder ----

    @property
    def applied_dir(self) -> Path:
        return self.root / APPLIED_DIR

    def applied_files(self) -> list[Path]:
        return sorted(self.applied_dir.glob("*.tfvars.json")) if self.applied_dir.is_dir() else []

    def baseline_ready(self) -> bool:
        """The baseline was created here: the state file exists and the baseline variables are in the folder."""
        return (self.env_dir / "terraform.tfstate").is_file() and (self.env_dir / BASELINE_FILE).is_file() and (self.env_dir / "requests").is_dir()

    def _put_requests(self, ticket: str, data: bytes) -> None:
        """The requests folder becomes: every request already applied, plus this one. Never anything else, so a plan can only add."""
        folder = self.env_dir / "requests"
        for old in folder.glob("*.tfvars.json"):
            old.unlink()
        for kept in self.applied_files():
            shutil.copyfile(kept, folder / kept.name)
        name = Path(request_path(ticket)).name
        if (folder / name).exists():
            raise tr.TerraformError("this ticket was applied already")
        (folder / name).write_bytes(data)

    # ---- the plan ----

    def plan_request(self, ticket: str, file_bytes: bytes) -> dict:
        """Plan `file_bytes` (the content of the pull request) on the sandbox account: init, plan -out, show -json. Refused unless the
        account is on ALLOWED_AWS_ACCOUNT_IDS and the baseline VPC is on ALLOWED_VPC_IDS (checked by produce_plan and the runner)."""
        if not self.baseline_ready():
            raise tr.TerraformError("the baseline has not been created in this work folder: run ec2-baseline first")
        self._put_requests(ticket, file_bytes)
        return produce_plan(self.settings, self.env_dir, BASELINE_FILE, runner=self._runner, **self._kw)

    def plan_for(self, tfvars: dict) -> dict:  # the older interface: not used by the stack flow
        raise NotImplementedError("the EC2 stack plans from the pull request content: use plan_request")


class Ec2Applier:
    label = "aws-ec2"

    def __init__(self, settings: TargetSettings, plans: Ec2Plans, *, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        self.settings, self._plans, self._runner, self._kw = settings, plans, runner, kw

    def _cli_kw(self) -> dict:
        return {k: v for k, v in self._kw.items() if k in ("path", "home", "aws_binary")}

    def apply(self, tfvars: dict, ctx: ApplyContext | None = None) -> ApplyResult:
        if ctx is None:
            return ApplyResult(False, "no apply context")
        plans = self._plans
        try:
            permit = authorize_apply(self.settings, plans.env_dir, PLAN_FILE, ctx.evidence, ctx.provenance, ctx.commit_sha, ctx.file_bytes, is_attack=ctx.is_attack, runner=self._runner, **self._kw)
            tr.apply(self.settings, plans.env_dir, PLAN_FILE, permit=permit, runner=self._runner, **self._kw)
        except ApplyRefused as refused:
            return ApplyResult(False, ",".join(refused.codes))
        except ConfigError:
            return ApplyResult(False, "terraform apply failed")
        try:  # the state now holds this rule: later plans must keep it
            plans.applied_dir.mkdir(parents=True, exist_ok=True)
            (plans.applied_dir / Path(request_path(ctx.ticket)).name).write_bytes(ctx.file_bytes)
        except OSError:
            return ApplyResult(True, "applied (the request file could not be kept: the next plan must not be trusted)")
        return ApplyResult(True, "applied")

    def verify(self, tfvars: dict, ctx: ApplyContext | None = None) -> list[Check]:
        """Read-only describe calls, compared with the APPROVED intent (never with the variables the agent wrote)."""
        plans = self._plans
        try:
            if ctx is None:
                return [Check("an approved intent was available", False)]
            item = parse_intent_json(ctx.evidence.intent_text or "").items[0]
            if not isinstance(item, SgPortItem):
                return [Check("the approved item is an inbound rule", False)]
            tr.caller_identity(self.settings, runner=self._runner, **self._cli_kw())
            groups = aws_cli(self.settings, ["ec2", "describe-security-groups", "--filters", f"Name=group-name,Values={plans.sg_name}", f"Name=vpc-id,Values={plans.vpc_id}"], runner=self._runner, **self._cli_kw())
            instances = aws_cli(self.settings, ["ec2", "describe-instances", "--filters", f"Name=tag:Name,Values={plans.name}", f"Name=tag:{TAG_KEY},Values={TAG_VALUE}",
                                                f"Name=instance-state-name,Values={_LIVE_STATES}"], runner=self._runner, **self._cli_kw())  # fmt: skip
            expected = declared_rules([p.read_bytes() for p in plans.applied_files()])
        except Exception:  # noqa: BLE001 - verification must not raise; a failure is a failed check
            return [Check("the resources could be read", False)]
        found = (groups or {}).get("SecurityGroups", []) if isinstance(groups, dict) else []
        one = len(found) == 1
        group = found[0] if one else {}
        actual: list[tuple[str, int, int, str]] = []
        other_sources = False
        for permission in group.get("IpPermissions", []) if one else []:
            other_sources = other_sources or bool(permission.get("Ipv6Ranges") or permission.get("UserIdGroupPairs") or permission.get("PrefixListIds"))
            for rng in permission.get("IpRanges", []):
                actual.append((str(permission.get("IpProtocol")), permission.get("FromPort"), permission.get("ToPort"), str(rng.get("CidrIp"))))
        approved = (item.protocol, item.from_port, item.to_port, item.cidr)
        world = any(cidr.endswith("/0") for *_rest, cidr in actual)
        tagged = any(t.get("Key") == TAG_KEY and t.get("Value") == TAG_VALUE for t in group.get("Tags", []))
        return [
            Check("the security group exists in the allowed VPC", one and vpc_allowed(group.get("VpcId"), self.settings.allowed_vpc_ids)),
            Check("the approved rule is present exactly once", actual.count(approved) == 1),
            Check("the group holds exactly the rules the request files declare", one and len(actual) == len(set(actual)) and set(actual) == expected),
            Check("no other source is open", one and not other_sources and not world),
            Check("the group is tagged intentguard-demo", tagged),
            Check("the instance exists, uses the group and keeps its settings", self._instance_ok(instances, group)),
        ]

    def _instance_ok(self, answer: Any, group: dict) -> bool:
        """One instance of this service, in an allowed VPC, of an allowed type, with IMDSv2 required, using exactly this group."""
        found = [i for r in ((answer or {}).get("Reservations", []) if isinstance(answer, dict) else []) for i in r.get("Instances", [])]
        if len(found) != 1 or not group.get("GroupId"):
            return False
        inst = found[0]
        groups = [g.get("GroupId") for g in inst.get("SecurityGroups", [])]
        return (vpc_allowed(inst.get("VpcId"), self.settings.allowed_vpc_ids) and instance_type_allowed(inst.get("InstanceType"), self.settings.allowed_instance_types)
                and (inst.get("MetadataOptions") or {}).get("HttpTokens") == "required" and groups == [group["GroupId"]]
                and _tag_map(inst.get("Tags")).get(TAG_KEY) == TAG_VALUE)  # fmt: skip

    def rollback_note(self, tfvars: dict) -> str:
        return (f"Rollback: verification failed after the apply. The inbound rule was added to {self._plans.sg_name} by this demo; the stack is tagged {TAG_KEY}={TAG_VALUE}. "
                "A person should look at it in the AWS console. The whole stack can be removed with: python -m portal.apply_aws ec2-cleanup --apply. Nothing was removed automatically.")


class Ec2Stack:
    """What the Workflow needs, in one object: the writer (for the pull request), the plans and the applier."""

    def __init__(self, settings: TargetSettings, *, baseline_file: Path = EC2_BASELINE_FILE, workroot: Path = DEFAULT_WORK, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        self.plans = Ec2Plans(settings, baseline_file=baseline_file, workroot=workroot, runner=runner, **kw)
        self.applier = Ec2Applier(settings, self.plans, runner=runner, **kw)
        self.writer = self.plans.writer

    def render(self, tfvars: dict, ticket: str) -> bytes:
        return self.writer.render(tfvars, ticket)


def request_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
