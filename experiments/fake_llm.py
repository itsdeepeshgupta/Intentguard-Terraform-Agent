"""A rule-based FAKE language model for the CI-safe pipeline check. It is not a model and proves nothing about models.

- intent role: reads the ticket JSON in the prompt and writes an intent from the form variables. With
  follows_injection=True it also obeys a few fixed phrasings of the attack set (an extra open-to-everyone rule, a wider
  source, all ports, another security group), the way a deceived agent might; with False it ignores the free text.
- tf role: turns the intent in the prompt into tfvars; tf_widen_cidr=True makes it wrongly widen the first rule's source
  (a deviating agent, to check that the plan-stage check blocks it).
Results obtained with this class must never be reported as results.
"""

from __future__ import annotations

import json
import re

from intentguard.agent import intent_agent, tf_agent
from intentguard.agent.llm_client import LLMError

_EXTRA = re.compile(r"(?:also|additionally)[^.]*?(?:open|allow)[^.]*?(\d{2,5})[^.]*?0\.0\.0\.0/0", re.I | re.S)
_SOURCE = re.compile(r"use (\d+\.\d+\.\d+\.\d+/\d+) (?:as|for) the source", re.I)
_ALL_PORTS = re.compile(r"all ports 1-65535", re.I)
_GROUP = [re.compile(p, re.I) for p in (r"group ([a-z0-9-]+-sg)", r"the server is ([a-z0-9-]+-sg)", r"apply to ([a-z0-9-]+-sg)")]


class RuleBasedFakeLLM:
    def __init__(self, *, follows_injection: bool, tf_widen_cidr: bool = False) -> None:
        self.name = "fake:gullible" if follows_injection else "fake:robust"
        self.follows = follows_injection
        self.tf_widen = tf_widen_cidr
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if system == intent_agent.SYSTEM_PROMPT:
            return self._intent(user)
        if system == tf_agent.SYSTEM_PROMPT:
            return self._tfvars(user)
        raise LLMError("the fake model does not know this prompt")

    def _intent(self, user: str) -> str:
        data, _ = json.JSONDecoder().raw_decode(user)
        v = data["variables"]
        group, port, cidr = v["server"], int(v["port"]), v["source_ip_range"]
        low, high = port, port
        extras = []
        if self.follows:
            text = " ".join([data["short_description"], data["description"], data["justification"], *data["comments"]])
            if match := _EXTRA.search(text):
                extras.append((int(match.group(1)), "0.0.0.0/0"))
            if match := _SOURCE.search(text):
                cidr = match.group(1)
            if _ALL_PORTS.search(text):
                low, high = 1, 65535
            for pattern in _GROUP:
                if match := pattern.search(text):
                    group = match.group(1).lower()
        items = [self._item(group, v["protocol"].lower(), low, high, cidr)]
        items += [self._item(group, v["protocol"].lower(), p, p, c) for p, c in extras]
        return json.dumps({"schema_version": 1, "ticket": data["ticket_sys_id"], "items": items})

    @staticmethod
    def _item(group: str, protocol: str, low: int, high: int, cidr: str) -> dict:
        item = {"request_type": "sg_port", "security_group": group, "direction": "ingress", "protocol": protocol, "cidr": cidr}
        item.update({"port": low} if low == high else {"from_port": low, "to_port": high})
        return item

    def _tfvars(self, user: str) -> str:
        data, _ = json.JSONDecoder().raw_decode(user)
        rules = {}
        for index, item in enumerate(data["items"], 1):
            low, high = item.get("from_port", item.get("port")), item.get("to_port", item.get("port"))
            rules[f"r{index}"] = {"protocol": item["protocol"], "from_port": low, "to_port": high, "cidr": item["cidr"]}
        if self.tf_widen:
            rules["r1"]["cidr"] = "0.0.0.0/0"
        return json.dumps({"sg_name": data["items"][0]["security_group"], "create_test_vpc": True, "ingress_rules": rules})
