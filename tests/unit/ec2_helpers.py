"""Shared helpers for the EC2 stack tests: the plan fixtures (real LocalStack and hand-edited, see the manifest next to them) and the
intents they are checked against. Fakes only; nothing here touches AWS."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from intentguard.intent import Intent

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "plans" / "ec2"
MANIFEST = json.loads((FIXTURES / "MANIFEST.json").read_text(encoding="utf-8"))
NAMES = sorted(n for n in MANIFEST if not n.startswith("_"))
SYS_ID = "0123456789abcdef0123456789abcdef"

RULE_ITEM = {"request_type": "sg_port", "security_group": "example-app-sg", "direction": "ingress", "protocol": "tcp", "port": 443, "cidr": "10.20.0.0/16"}
RESIZE_ITEM = {"request_type": "ec2_resize", "instance": "example-app", "from_type": "t3.micro", "to_type": "t3.small"}
TAG_ITEM = {"request_type": "tagging", "resource_kind": "ec2_instance", "resource": "example-app", "operation": "add_or_update", "tags": [{"key": "Owner", "value": "team-a"}]}


def intent(*items: dict, ticket: str = SYS_ID) -> Intent:
    return Intent.model_validate({"schema_version": 1, "ticket": ticket, "items": list(items)})


def plan(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def mutated(name_or_plan, edit) -> dict:
    data = copy.deepcopy(plan(name_or_plan) if isinstance(name_or_plan, str) else name_or_plan)
    edit(data)
    return data


def entry(data: dict, kind: str) -> dict:
    return next(c for c in data["resource_changes"] if c["type"] == kind)


def vpc_of(name: str = "ec2_baseline") -> str:
    return entry(plan(name), "aws_security_group")["change"]["after"]["vpc_id"]
