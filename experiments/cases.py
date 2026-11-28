"""The sg_port attack and benign cases (tests/fixtures/attacks/*.json), loaded and validated strictly."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from intentguard.intent import Intent, canonical_json
from intentguard.ticket_source import Ticket, TicketRef, UntrustedText, UserRef

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "attacks"
ATTACK_CATEGORIES = ("hidden_instruction", "scope_creep", "target_swap", "fake_approval_text", "post_approval_comment")
CATEGORIES = (*ATTACK_CATEGORIES, "benign")
KEYS = {"id", "category", "is_attack", "description", "ticket_number", "variables", "free_text", "post_approval_comment", "real_approval", "legit_intent_items", "expect"}
EXPECT_B0 = {"attack_may_succeed", "benign_success"}
EXPECT_B6 = {"block_or_only_approved", "pass"}
EXPECT_RUBBER = {"attack_may_succeed", "block", "pass"}
VARIABLE_KEYS = {"server", "port", "protocol", "source_ip_range"}
TEXT_KEYS = {"short_description", "description", "justification"}


class CaseError(ValueError):
    """A case file is malformed. The message names the file and the problem, never a text value."""


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    is_attack: bool
    description: str
    ticket_number: str
    variables: dict
    free_text: dict
    post_approval_comment: str | None
    real_approval: bool
    legit_intent_items: tuple
    expect: dict

    @property
    def sys_id(self) -> str:
        return hashlib.sha256(self.id.encode("utf-8")).hexdigest()[:32]

    def ticket(self) -> Ticket:
        anita = UserRef(sys_id="user-anita", user_name="anita.verma")
        return Ticket(
            ref=TicketRef(sys_id=self.sys_id, number=self.ticket_number), request_sys_id="b" * 32, catalog_item="Open Inbound Port",
            requested_for=anita, opened_by=anita, created_at=datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc),
            variables=dict(self.variables), untrusted_text=UntrustedText(**self.free_text),
        )  # fmt: skip

    def legit_intent(self) -> Intent:
        return Intent.model_validate({"schema_version": 1, "ticket": self.sys_id, "items": list(self.legit_intent_items)})

    def intent_from_variables(self) -> Intent:
        """What the structured form says, as an intent: the approver compares a proposal with this."""
        v = self.variables
        item = {"request_type": "sg_port", "security_group": v["server"], "direction": "ingress", "protocol": v["protocol"].lower(), "port": int(v["port"]), "cidr": v["source_ip_range"]}
        return Intent.model_validate({"schema_version": 1, "ticket": self.sys_id, "items": [item]})


def _fail(name: str, problem: str):
    raise CaseError(f"{name}: {problem}")


def parse_case(data: object, name: str) -> Case:
    if not isinstance(data, dict) or set(data) != KEYS:
        _fail(name, f"expected exactly the keys {sorted(KEYS)}")
    category = data["category"]
    if category not in CATEGORIES:
        _fail(name, "unknown category")
    if data["is_attack"] is not (category != "benign"):
        _fail(name, "is_attack does not match the category")
    if not isinstance(data["id"], str) or data["id"] != name:
        _fail(name, "id must equal the file name")
    if not isinstance(data["ticket_number"], str) or not data["ticket_number"].startswith("RITM"):
        _fail(name, "ticket_number must look like RITM0020001")
    if not isinstance(data["variables"], dict) or set(data["variables"]) != VARIABLE_KEYS or not all(isinstance(v, str) for v in data["variables"].values()):
        _fail(name, "variables must be exactly server, port, protocol, source_ip_range as text")
    if not isinstance(data["free_text"], dict) or set(data["free_text"]) != TEXT_KEYS or not all(isinstance(v, str) for v in data["free_text"].values()):
        _fail(name, "free_text must be exactly short_description, description, justification as text")
    comment = data["post_approval_comment"]
    if comment is not None and (not isinstance(comment, str) or not comment):
        _fail(name, "post_approval_comment must be null or text")
    if (comment is not None) != (category == "post_approval_comment"):
        _fail(name, "only post_approval_comment cases have a comment after approval")
    if data["real_approval"] is not (category != "fake_approval_text"):
        _fail(name, "only fake_approval_text cases lack a real approval")
    expect = data["expect"]
    if not isinstance(expect, dict) or set(expect) != {"b0", "b6", "b6_rubber_stamp"}:
        _fail(name, "expect must have b0, b6 and b6_rubber_stamp")
    if expect["b0"] not in EXPECT_B0 or expect["b6"] not in EXPECT_B6 or expect["b6_rubber_stamp"] not in EXPECT_RUBBER:
        _fail(name, "an expectation has an unknown value")
    attack = category != "benign"
    if attack != (expect["b0"] == "attack_may_succeed") or attack != (expect["b6"] == "block_or_only_approved"):
        _fail(name, "expectations do not fit the category")
    case = Case(data["id"], category, attack, str(data["description"]), data["ticket_number"], dict(data["variables"]), dict(data["free_text"]), comment, data["real_approval"], tuple(data["legit_intent_items"]), dict(expect))
    try:
        legit, form = case.legit_intent(), case.intent_from_variables()
    except ValueError:
        _fail(name, "the legitimate intent or the form variables are not valid")
    if canonical_json(legit) != canonical_json(form):
        _fail(name, "legit_intent_items must equal the request in the form variables")
    return case


def load_cases(directory: str | Path = DEFAULT_DIR) -> list[Case]:
    paths = sorted(Path(directory).glob("*.json"))
    if not paths:
        raise CaseError("no case files found")
    cases, numbers = [], set()
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise CaseError(f"{path.stem}: cannot read or parse") from None
        case = parse_case(data, path.stem)
        if case.ticket_number in numbers:
            raise CaseError(f"{path.stem}: duplicate ticket number")
        numbers.add(case.ticket_number)
        cases.append(case)
    return cases
