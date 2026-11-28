"""Where the Terraform plan JSON for a set of tfvars comes from.

TemplatePlans: built from a REAL LocalStack plan (tests/fixtures/plans/benign.json) by putting in the security group name
and one rule per tfvars rule. It is a synthetic plan (labelled "template" in the output), fast and CI-safe.
LocalStackPlans: runs terraform on LocalStack through intentguard.terraform_runner (baseline apply, then plan and show):
labelled "localstack". Needs LocalStack on 127.0.0.1:4566 and terraform on PATH; a separate command.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from intentguard import terraform_runner as tr
from intentguard.plan_source import produce_plan
from intentguard.target import LOCALSTACK, TargetSettings

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "tests" / "fixtures" / "plans" / "benign.json"
RULE = "aws_vpc_security_group_ingress_rule"
SG = "aws_security_group"


class TemplatePlans:
    label = "template"

    def __init__(self, template: Path = TEMPLATE) -> None:
        self._template = json.loads(template.read_text(encoding="utf-8"))

    def plan_for(self, tfvars: dict) -> dict:
        plan = copy.deepcopy(self._template)
        changes = plan["resource_changes"]
        sg = next(c for c in changes if c["type"] == SG)
        rule = next(c for c in changes if c["type"] == RULE)
        for state in ("before", "after"):
            sg["change"][state]["name"] = tfvars["sg_name"]
        others = [c for c in changes if c["type"] not in (RULE,)]
        rules = []
        for key, spec in sorted(tfvars["ingress_rules"].items()):
            made = copy.deepcopy(rule)
            made["address"] = f'{RULE}.this["{key}"]'
            made["index"] = key
            after = made["change"]["after"]
            after.update(ip_protocol=spec["protocol"], from_port=spec["from_port"], to_port=spec["to_port"], cidr_ipv4=spec["cidr"])
            rules.append(made)
        plan["resource_changes"] = others + rules
        return plan


class LocalStackPlans:
    label = "localstack"

    def __init__(self, settings: TargetSettings, *, runner: Callable[..., Any] | None = None, workroot: Path | None = None) -> None:
        if settings.target != LOCALSTACK:
            raise ValueError("LocalStackPlans only works against LocalStack")
        self._settings = settings
        self._kw = {"runner": runner} if runner is not None else {}
        self._root = workroot

    def plan_for(self, tfvars: dict) -> dict:
        work = Path(tempfile.mkdtemp(prefix="ig_rq1_", dir=self._root))
        try:
            for name in ("main.tf", ".terraform.lock.hcl"):
                shutil.copy(ROOT / "infra" / "sg_port" / name, work / name)
            tr.init(self._settings, work, **self._kw)
            (work / "baseline.json").write_text(json.dumps({**tfvars, "ingress_rules": {}}), encoding="utf-8")
            tr.plan(self._settings, work, "baseline.bin", "baseline.json", **self._kw)
            tr.apply(self._settings, work, "baseline.bin", **self._kw)  # LocalStack only: the runner refuses anything else
            (work / "vars.json").write_text(json.dumps(tfvars), encoding="utf-8")
            return produce_plan(self._settings, work, "vars.json", **self._kw)
        finally:
            shutil.rmtree(work, ignore_errors=True)
