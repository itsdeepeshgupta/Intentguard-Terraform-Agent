"""A fake `terraform` and `aws` for the real-AWS tests. Nothing here runs a real binary or touches a network. It records every
call so a test can assert what did (not) run."""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

from experiments.cases import load_cases
from experiments.pipeline import build_evidence
from experiments.plans import TemplatePlans
from intentguard.provenance import build_record
from intentguard.target import TargetSettings
from tests.creds import make_aws_key_id, make_secret_key, make_token

VPC = "vpc-66ce3e7f05cb661f4"
OTHER_VPC = "vpc-0123456789abcdef0"
ACCOUNT = "123456789012"
KEY, SECRET, TOKEN = make_aws_key_id(), make_secret_key(), make_token()
COMMIT = "a" * 40


def aws_settings(**over) -> TargetSettings:
    base = dict(target="aws", region="ap-south-1", access_key_id=KEY, secret_access_key=SECRET, session_token=TOKEN,
                allowed_account_ids=(ACCOUNT,), allowed_vpc_ids=(VPC,), allow_apply=True)  # fmt: skip
    base.update(over)
    return TargetSettings(**base)


def benign_case():
    return next(c for c in load_cases() if c.category == "benign" and not c.post_approval_comment and c.real_approval)


def tfvars_for(case) -> dict:
    item = case.legit_intent().items[0]
    return {"sg_name": item.security_group, "ingress_rules": {"rule": {"protocol": item.protocol, "from_port": item.from_port, "to_port": item.to_port, "cidr": item.cidr}}}


def plan_for(tfvars: dict, *, vpc: str = VPC, sg_action: str = "no-op") -> dict:
    plan = TemplatePlans().plan_for(tfvars)
    for change in plan["resource_changes"]:
        if change["type"] == "aws_security_group":
            change["change"]["actions"] = [sg_action]
            change["change"]["after"]["vpc_id"] = vpc
    plan["terraform_version"] = "1.17.2"
    return plan


class FakeAws:
    """Callable with the subprocess.run signature. `plan` is the JSON `terraform show -json` answers."""

    def __init__(self, plan: dict | None = None, account: str = ACCOUNT, groups: list | None = None) -> None:
        self.plan, self.account, self.groups = plan, account, groups or []
        self.calls: list[list[str]] = []
        self.envs: list[dict] = []
        self.tamper_on_show = False
        self.fail_sts = False
        self.deleted: list[str] = []

    def kinds(self) -> list[str]:
        out = []
        for cmd in self.calls:
            name = Path(cmd[0]).name
            out.append(f"aws {cmd[1]} {cmd[2]}" if name.startswith("aws") else f"terraform {cmd[1]}")
        return out

    def count(self, text: str) -> int:
        return sum(1 for k in self.kinds() if k.startswith(text))

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        self.envs.append(dict(kw.get("env") or {}))
        done = lambda out="", code=0, err="": subprocess.CompletedProcess(cmd, code, out, err)  # noqa: E731
        name = Path(cmd[0]).name
        if name.startswith("aws"):
            sub = cmd[1:3]
            if sub == ["sts", "get-caller-identity"]:
                return done(json.dumps({"Account": self.account}), 1 if self.fail_sts else 0)
            if sub == ["ec2", "describe-security-groups"]:
                return done(json.dumps({"SecurityGroups": copy.deepcopy(self.groups)}))
            if sub == ["ec2", "delete-security-group"]:
                self.deleted.append(cmd[cmd.index("--group-id") + 1])
                return done("")
            return done("", 1)
        cwd = Path(kw["cwd"])
        verb = cmd[1]
        if verb == "plan":
            out = next(a for a in cmd if a.startswith("-out=")).split("=", 1)[1]
            (cwd / out).write_bytes(b"planbytes-" + str(len(self.calls)).encode())
            return done("planned")
        if verb == "show":
            if self.tamper_on_show:
                (cwd / cmd[-1]).write_bytes(b"swapped")
            return done(json.dumps(self.plan))
        return done("ok")


def good_case(tmp: Path, *, vpc: str = VPC):
    """(case, tfvars, evidence, plan, request bytes, provenance record) for a benign approved request."""
    from portal.demo_vars import render_request_file, to_request_vars

    case = benign_case()
    tf = tfvars_for(case)
    evidence = build_evidence(case, case.legit_intent(), approved=True)
    plan = plan_for(tf, vpc=vpc)
    data = render_request_file(to_request_vars(tf, vpc))
    from datetime import datetime, timezone

    record = build_record(ticket_sys_id=evidence.ticket.sys_id, intent_hash=evidence.binding.bound_hash, plan_json=plan, commit_sha=COMMIT, tfvars_bytes=data,
                          terraform_version="1.17.2", target="aws", created_at=datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc))  # fmt: skip
    return case, tf, evidence, plan, data, record
