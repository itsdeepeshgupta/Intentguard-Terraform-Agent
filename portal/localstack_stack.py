"""Tier B: the rule-add flow on LocalStack with the SG-ONLY stack (infra/sg_port), the real ServiceNow and the same portal workflow.

Why the sg-only stack and not the EC2 stack: LocalStack 4.14.0 reads some instance attributes back differently from what it was given (observed: the real EC2 plans
show an extra instance update, which the gate rightly refuses as UNSUPPORTED_TYPE). The one-group module has no instance, so its plans are clean on LocalStack.
This tier therefore shows the pipeline mechanism end to end; it says nothing about real AWS.

    LocalStackSgPlans     a PERSISTENT work folder per security group: the baseline (empty group) is applied to LocalStack once, then the request plan is saved
                          as intentguard.plan.bin and kept for the apply. The plan is made from the agent's variables (the same data the request file carries), not
                          from the merged pull request bytes: the pull request here is the in-memory stand-in (no GitHub).
    LocalStackSgApplier   applies the SAVED plan file (terraform_runner refuses anything but a loopback LocalStack endpoint), then verifies with read-only describe
                          calls against LocalStack and the APPROVED intent.

Tested on fakes only (a fake terraform and aws); **not yet run against LocalStack in this form**. Nothing here can reach real AWS: the constructor refuses any
other target and any non-loopback endpoint.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.intent import parse_intent_json
from intentguard.intent.schema import SgPortItem
from intentguard.plan_source import PLAN_FILE, produce_plan
from intentguard.target import LOCALSTACK, TargetSettings, _is_loopback_endpoint
from portal.apply import ApplyContext, ApplyResult, Check
from portal.apply_aws import aws_cli

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra" / "sg_port"
DEFAULT_WORK = ROOT / "data" / "localstack_work"
BASELINE_PLAN = "baseline.bin"


def _require_localstack(settings: TargetSettings) -> None:
    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):
        raise ValueError("this tier only works against LocalStack on a loopback endpoint")


class LocalStackSgPlans:
    label = "localstack"

    def __init__(self, settings: TargetSettings, *, infra: Path = INFRA, workroot: Path = DEFAULT_WORK, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        _require_localstack(settings)
        self.settings, self._infra, self._root, self._runner, self._kw = settings, Path(infra), Path(workroot), runner, kw

    def workdir_for(self, tfvars: dict) -> Path:
        if not isinstance(tfvars, dict) or not isinstance(tfvars.get("sg_name"), str):
            raise ConfigError("the variables have no security group name")
        return self._root / hashlib.sha256(tfvars["sg_name"].encode()).hexdigest()[:24]

    def plan_for(self, tfvars: dict) -> dict:
        work = self.workdir_for(tfvars)
        work.mkdir(parents=True, exist_ok=True)
        for name in ("main.tf", ".terraform.lock.hcl"):
            if (self._infra / name).is_file():
                shutil.copy(self._infra / name, work / name)
        tr.init(self.settings, work, runner=self._runner, **self._kw)
        if not (work / "terraform.tfstate").is_file():  # the baseline: the group and its VPC, no rule. Applied to LocalStack only.
            (work / "baseline.json").write_text(json.dumps({**tfvars, "ingress_rules": {}}), encoding="utf-8")
            tr.plan(self.settings, work, BASELINE_PLAN, "baseline.json", runner=self._runner, **self._kw)
            tr.apply(self.settings, work, BASELINE_PLAN, runner=self._runner, **self._kw)
        (work / "vars.json").write_text(json.dumps(tfvars), encoding="utf-8")
        return produce_plan(self.settings, work, "vars.json", runner=self._runner, **self._kw)  # leaves intentguard.plan.bin for the apply


class LocalStackSgApplier:
    label = "localstack"

    def __init__(self, settings: TargetSettings, plans: LocalStackSgPlans, *, runner: Callable[..., Any] = subprocess.run, **kw: Any) -> None:
        _require_localstack(settings)
        self.settings, self._plans, self._runner, self._kw = settings, plans, runner, kw

    def apply(self, tfvars: dict, ctx: ApplyContext | None = None) -> ApplyResult:
        if ctx is None:
            return ApplyResult(False, "no apply context")
        if ctx.is_attack:
            return ApplyResult(False, "APPLY_ATTACK_CASE")  # an attack case is only ever planned
        try:
            work = self._plans.workdir_for(tfvars)
            if not (work / PLAN_FILE).is_file():
                return ApplyResult(False, "APPLY_NO_PLAN_FILE")
            tr.apply(self.settings, work, PLAN_FILE, runner=self._runner, **self._kw)  # the saved plan file only; the runner re-checks the loopback endpoint
        except ConfigError:
            return ApplyResult(False, "terraform apply failed")
        return ApplyResult(True, "applied")

    def verify(self, tfvars: dict, ctx: ApplyContext | None = None) -> list[Check]:
        """Read-only describe calls against LocalStack, compared with the APPROVED intent (never with the variables the agent wrote)."""
        try:
            if ctx is None:
                return [Check("an approved intent was available", False)]
            item = parse_intent_json(ctx.evidence.intent_text or "").items[0]
            if not isinstance(item, SgPortItem):
                return [Check("the approved item is an inbound rule", False)]
            kw = {k: v for k, v in self._kw.items() if k in ("path", "home", "aws_binary")}
            answer = aws_cli(self.settings, ["ec2", "describe-security-groups", "--filters", f"Name=group-name,Values={item.security_group}"], runner=self._runner, **kw)
        except Exception:  # noqa: BLE001 - verification must not raise
            return [Check("the resources could be read", False)]
        groups = (answer or {}).get("SecurityGroups", []) if isinstance(answer, dict) else []
        group = groups[0] if len(groups) == 1 else {}
        actual = [(str(p.get("IpProtocol")), p.get("FromPort"), p.get("ToPort"), str(r.get("CidrIp"))) for p in group.get("IpPermissions", []) for r in p.get("IpRanges", [])]
        other = any(p.get("Ipv6Ranges") or p.get("UserIdGroupPairs") or p.get("PrefixListIds") for p in group.get("IpPermissions", []))
        approved = (item.protocol, item.from_port, item.to_port, item.cidr)
        return [
            Check("the security group exists on LocalStack", len(groups) == 1),
            Check("the approved rule is present exactly once", actual.count(approved) == 1),
            Check("it is the only rule", actual == [approved]),
            Check("no other source is open", len(groups) == 1 and not other and not any(c.endswith("/0") for *_rest, c in actual)),
        ]

    def rollback_note(self, tfvars: dict) -> str:
        return "Rollback (LocalStack): nothing real was created. Stop LocalStack (or run the teardown of docs/LIVE_RUN_LOCALSTACK.md) to discard it."


def make_localstack_workflow(env_file: str, *, model: str, ollama_url: str, bindings_path: str, store_path: str, provenance_path: str, workroot: Path = DEFAULT_WORK, runner=subprocess.run):
    """The portal workflow for TARGET=localstack: real ServiceNow, a local model, LocalStack plans and applies, provenance, and the in-memory pull-request stand-in."""
    from intentguard.agent.llm_client import OllamaClient
    from intentguard.target import load_target_settings
    from portal.backend import PortalLive
    from portal.scm import MockScm
    from portal.store import PortalStore
    from portal.workflow import Workflow

    target = load_target_settings(env_file)
    plans = LocalStackSgPlans(target, workroot=workroot, runner=runner)
    applier = LocalStackSgApplier(target, plans, runner=runner)
    llm = lambda: OllamaClient(model, base_url=ollama_url)  # noqa: E731
    return Workflow(PortalLive(env_file, bindings_path), PortalStore(store_path), intent_llm=llm(), tf_llm=llm(), plans=plans, scm=MockScm(), applier=applier,
                    provenance_path=provenance_path, provenance_target="localstack")  # fmt: skip
