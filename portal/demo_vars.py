"""The request file of the demo infrastructure repo: five variables (vpc_id, name, port, protocol, cidr), written as
canonical JSON bytes. One function turns the agent's tfvars into it, so the pull request, the plan and the later checks all
see the very same bytes. Pure. Tested on fakes only."""

from __future__ import annotations

import json


class NotExpressible(ValueError):
    """The tfvars cannot be written as one request file (the demo module opens one port per request)."""


def to_request_vars(tfvars: dict, vpc_id: str) -> dict:
    """{vpc_id, name, port, protocol, cidr} from the agent's tfvars. Exactly one rule, one port, tcp or udp."""
    if not isinstance(tfvars, dict) or not isinstance(tfvars.get("sg_name"), str):
        raise NotExpressible("the variables have no security group name")
    rules = tfvars.get("ingress_rules")
    if not isinstance(rules, dict) or len(rules) != 1:
        raise NotExpressible("the demo module opens exactly one port per request")
    rule = next(iter(rules.values()))
    if not isinstance(rule, dict) or rule.get("from_port") != rule.get("to_port") or not isinstance(rule.get("from_port"), int) or isinstance(rule.get("from_port"), bool):
        raise NotExpressible("the demo module opens a single port, not a range")
    if rule.get("protocol") not in ("tcp", "udp") or not isinstance(rule.get("cidr"), str):
        raise NotExpressible("the demo module supports tcp and udp with one IPv4 range")
    return {"vpc_id": vpc_id, "name": tfvars["sg_name"], "port": rule["from_port"], "protocol": rule["protocol"], "cidr": rule["cidr"]}


def render_request_file(request_vars: dict) -> bytes:
    """Canonical bytes of the request file: sorted keys, two-space indent, a final newline, UTF-8."""
    return (json.dumps(request_vars, indent=2, sort_keys=True) + "\n").encode("utf-8")


class SgWriter:
    """The writer of the older one-group module: requests/<TICKET>.tfvars.json at the repository root, five variables."""

    def __init__(self, vpc_id: str) -> None:
        self.vpc_id = vpc_id

    def render(self, tfvars: dict, ticket: str) -> bytes:
        return render_request_file(to_request_vars(tfvars, self.vpc_id))

    def path(self, ticket: str) -> str:
        return request_file_name(ticket)


def request_file_name(ticket: str) -> str:
    """The path in the infra repo for one ticket. The ticket number is checked: it names a branch and a file."""
    import re

    if not re.fullmatch(r"[A-Z]{3,5}[0-9]{5,9}", ticket):
        raise ValueError("not a ticket number")
    return f"requests/{ticket}.tfvars.json"
