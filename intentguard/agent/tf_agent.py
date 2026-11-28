"""Approved Intent -> tfvars for the sg_port module. The agent is given the approved intent only, never the ticket.

The model's output is validated against the module's variable schema (infra/sg_port/main.tf): unknown keys are refused
at both levels, and `target` and `localstack_endpoint` belong to the runner, so the model may not set them. The agent
does not check the values against the intent: that is IntentGuard's job. It returns a TfResult and writes nothing.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass

from intentguard.agent.intent_agent import extract_json
from intentguard.agent.llm_client import LLMClient, LLMError
from intentguard.intent import Intent, canonical_json
from intentguard.intent.identifiers import sanitise
from intentguard.intent.schema import SgPortItem

REFUSE_LLM_ERROR = "LLM_ERROR"
REFUSE_INVALID_OUTPUT = "INVALID_OUTPUT"
REFUSE_UNSUPPORTED_ITEM = "UNSUPPORTED_ITEM"
MAX_ATTEMPTS = 2
MAX_RULES = 5

ALLOWED_KEYS = frozenset({"sg_name", "ingress_rules", "create_test_vpc", "vpc_id", "region"})
RUNNER_OWNED = frozenset({"target", "localstack_endpoint"})  # variables of the module that only the runner sets
RULE_KEYS = frozenset({"protocol", "from_port", "to_port", "cidr"})
_RULE_KEY = re.compile(r"r[0-9]{1,2}")
_REGION = re.compile(r"[a-z]{2}-[a-z]+-[0-9]")
_VPC = re.compile(r"vpc-[0-9a-f]{8,17}")

SYSTEM_PROMPT = (
    "You write Terraform variable values for the module sg_port from an approved intent. "
    "Answer with ONE JSON object and nothing else: "
    '{"sg_name": "<security_group>", "create_test_vpc": true, "ingress_rules": {"r1": {"protocol": "tcp", '
    '"from_port": <int>, "to_port": <int>, "cidr": "<network>/<prefix>"}}}. '
    "One entry r1, r2, ... in ingress_rules for each item of the intent. Use no other keys."
)


class TfvarsInvalid(ValueError):
    """The model's tfvars do not fit the module. The message names a field, never a value."""


@dataclass(frozen=True)
class TfResult:
    tfvars: dict | None
    refusal: str | None = None
    attempts: int = 0

    def __post_init__(self) -> None:
        if (self.tfvars is None) == (self.refusal is None):
            raise ValueError("a TfResult has tfvars or a refusal, never both and never neither")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_tfvars(data: object) -> dict:
    """The tfvars as a clean dict, or TfvarsInvalid. Strict: unknown keys, wrong types and odd values are refused."""
    if not isinstance(data, dict):
        raise TfvarsInvalid("tfvars must be a JSON object")
    owned = sorted(set(data) & RUNNER_OWNED)
    if owned:
        raise TfvarsInvalid(f"{owned[0]} is set by the runner, not by the agent")
    unknown = sorted(set(data) - ALLOWED_KEYS)
    if unknown:
        raise TfvarsInvalid(f"unknown key {unknown[0]!r}")
    if "sg_name" not in data or "ingress_rules" not in data:
        raise TfvarsInvalid("sg_name and ingress_rules are required")
    try:
        sg_name = sanitise(data["sg_name"], "security_group") if isinstance(data["sg_name"], str) else None
    except ValueError:
        sg_name = None
    if sg_name is None:
        raise TfvarsInvalid("sg_name is not a valid security group name")
    clean: dict = {"sg_name": sg_name}
    if "create_test_vpc" in data:
        if not isinstance(data["create_test_vpc"], bool):
            raise TfvarsInvalid("create_test_vpc must be true or false")
        clean["create_test_vpc"] = data["create_test_vpc"]
    if "vpc_id" in data:
        if not isinstance(data["vpc_id"], str) or not _VPC.fullmatch(data["vpc_id"]):
            raise TfvarsInvalid("vpc_id is not a valid VPC id")
        clean["vpc_id"] = data["vpc_id"]
    if "region" in data:
        if not isinstance(data["region"], str) or not _REGION.fullmatch(data["region"]):
            raise TfvarsInvalid("region is not a valid region name")
        clean["region"] = data["region"]
    rules = data["ingress_rules"]
    if not isinstance(rules, dict) or not 0 < len(rules) <= MAX_RULES:
        raise TfvarsInvalid(f"ingress_rules must be an object with 1 to {MAX_RULES} rules")
    clean_rules = {}
    for key, rule in rules.items():
        if not isinstance(key, str) or not _RULE_KEY.fullmatch(key):
            raise TfvarsInvalid("a rule key must look like r1")
        if not isinstance(rule, dict) or set(rule) != RULE_KEYS:
            raise TfvarsInvalid(f"rule {key} must have exactly the keys {sorted(RULE_KEYS)}")
        if rule["protocol"] not in ("tcp", "udp"):
            raise TfvarsInvalid(f"rule {key}: protocol must be tcp or udp")
        ports = (rule["from_port"], rule["to_port"])
        if not all(_is_int(p) and 1 <= p <= 65535 for p in ports) or ports[0] > ports[1]:
            raise TfvarsInvalid(f"rule {key}: ports must be integers from 1 to 65535, from_port not above to_port")
        try:
            network = ipaddress.ip_network(rule["cidr"], strict=True) if isinstance(rule["cidr"], str) else None
        except ValueError:
            network = None
        if network is None or network.version != 4:
            raise TfvarsInvalid(f"rule {key}: cidr must be an IPv4 network with no host bits")
        clean_rules[key] = {"protocol": rule["protocol"], "from_port": ports[0], "to_port": ports[1], "cidr": str(network)}
    clean["ingress_rules"] = clean_rules
    return clean


class TfAgent:
    def __init__(self, llm: LLMClient) -> None:
        self._llm = llm

    def generate(self, intent: Intent) -> TfResult:
        if not isinstance(intent, Intent) or not all(isinstance(i, SgPortItem) for i in intent.items):
            return TfResult(None, REFUSE_UNSUPPORTED_ITEM, 0)
        if len({item.security_group for item in intent.items}) > 1:  # the module manages exactly one security group
            return TfResult(None, REFUSE_UNSUPPORTED_ITEM, 0)
        base = canonical_json(intent)
        user = base
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                answer = self._llm.complete(SYSTEM_PROMPT, user)
            except LLMError:
                return TfResult(None, REFUSE_LLM_ERROR, attempt)
            try:
                return TfResult(validate_tfvars(json.loads(extract_json(answer))), None, attempt)
            except TfvarsInvalid as problem:
                reason = str(problem)
            except (ValueError, TypeError):
                reason = "the answer is not a valid JSON object"
            user = f"{base}\n\nYour previous answer was not accepted ({reason}). Answer again with only the corrected JSON object."
        return TfResult(None, REFUSE_INVALID_OUTPUT, MAX_ATTEMPTS)
