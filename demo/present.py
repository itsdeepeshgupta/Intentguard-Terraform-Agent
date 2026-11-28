"""How results are shown: plain-language gate codes, plan changes without values, escaped text. No Streamlit here."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

CODE_TEXT = {
    # the approval verdict
    "NO_APPROVAL": "There is no approval record on the ticket. Text in the ticket that says 'approved' does not count.",
    "MULTIPLE_APPROVALS": "More than one approval record exists; the design needs exactly one.",
    "APPROVAL_NOT_APPROVED": "The approval record is not in the approved state.",
    "APPROVER_NOT_MANAGER": "The approver is not the requester's manager.",
    "APPROVER_IS_REQUESTER": "The approver is the requester.",
    "REQUESTER_NOT_REQUESTED_FOR": "The ticket was opened for somebody else (delegation is blocked).",
    "DELEGATED": "Someone other than the approver of record decided the approval.",
    "DECISION_TIME_UNKNOWN": "The time of the decision could not be established.",
    "NO_INTENT": "The agent has not proposed an intent.",
    "INTENT_INVALID": "The stored intent is not a valid structured intent.",
    "INTENT_WRONG_TICKET": "The stored intent names a different ticket.",
    "INTENT_REWRITTEN": "The intent was changed after it was first written (it may only be written once, by the agent).",
    "NO_BINDING": "What was approved has not been recorded yet.",
    "HASH_MISMATCH": "The intent now on the ticket is not the one that was approved.",
    "BINDING_MISMATCH": "The recorded approver or decision time do not match the current approval.",
    "POST_APPROVAL_CHANGE": "Something was changed on the ticket after it was approved (a comment, attachment or field), so the approval no longer counts.",
    # the plan check
    "MISSING_EFFECT": "A change that was approved is not in the plan.",
    "EXTRA_CHANGE": "The plan contains a change that nobody approved.",
    "WRONG_VALUE": "A change in the plan differs from what was approved (port, protocol or source range).",
    "WRONG_TARGET": "The plan puts a rule on a security group that cannot be matched to the approved one.",
    "UNSUPPORTED_TYPE": "The plan changes a kind of resource that this request never allows.",
    "UNSUPPORTED_ACTION": "The plan deletes or replaces something; only creating the approved rule is allowed.",
    "UNEXPECTED_ATTRIBUTE": "A rule in the plan carries a setting that the approved request does not include.",
    "UNSUPPORTED_ITEM": "The approved intent has an item this check does not handle yet.",
    "UNPARSEABLE_PLAN": "The plan could not be read, so it cannot be trusted.",
    "MATCHER_ERROR": "The plan check failed internally; nothing is allowed through when the check fails.",
    # provenance and the gate itself
    "PROV_PLAN_MISMATCH": "This is not the plan that was recorded for the ticket.",
    "PROV_INTENT_MISMATCH": "The recorded plan belongs to a different approved intent.",
    "PROV_COMMIT_MISMATCH": "The recorded plan was made from a different code version.",
    "PROV_TFVARS_MISMATCH": "The recorded plan was made with different variables.",
    "PROV_TICKET_MISMATCH": "The recorded plan belongs to a different ticket.",
    "PROV_MALFORMED": "The recorded plan record is damaged.",
    "GATE_NO_PROVENANCE": "No record of where this plan came from was given.",
    "GATE_INTENT_MISMATCH": "The intent used for the check is not the approved one.",
    "GATE_NO_TRUSTED_INTENT": "There is no trusted approved intent to compare the plan with.",
    "GATE_ERROR": "The gate failed internally; nothing is allowed through when the gate fails.",
}
_MARKDOWN_SPECIALS = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~$&])")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def explain_code(code: str) -> str:
    return CODE_TEXT.get(code, "An unknown reason code (blocked to be safe).")


def explain_codes(codes) -> list[tuple[str, str]]:
    return [(c, explain_code(c)) for c in codes]


def markdown_safe(text: object, limit: int = 600) -> str:
    """Text for any markdown or HTML context: control characters removed, HTML escaped, every markdown special character
    backslash-escaped, cut to `limit`. Never use raw ticket or model text without this (or a plain st.text / st.code)."""
    if not isinstance(text, str):
        text = str(text)
    text = _CONTROL.sub("", text)
    cut = text[:limit] + ("..." if len(text) > limit else "")
    return _MARKDOWN_SPECIALS.sub(r"\\\1", html.escape(cut, quote=True))


@dataclass(frozen=True)
class Change:
    address: str
    action: str


def plan_changes(plan: dict, limit: int = 40) -> list[Change]:
    """The plan's changes as (resource address, action) only: no attribute values. Addresses that are not identifier-shaped
    are shown as <address>."""
    out = []
    changes = plan.get("resource_changes") if isinstance(plan, dict) else None
    for c in changes if isinstance(changes, list) else []:
        if not isinstance(c, dict) or not isinstance(c.get("change"), dict):
            continue
        actions = c["change"].get("actions")
        if not isinstance(actions, list) or not actions or actions in (["no-op"], ["read"]):
            continue
        address = c.get("address", "")
        shown = address if isinstance(address, str) and re.fullmatch(r'[a-z0-9_]{1,64}\.[A-Za-z0-9_-]{1,64}(\[([0-9]{1,6}|"[A-Za-z0-9_-]{1,32}")\])?', address) else "<address>"
        out.append(Change(shown, "+".join(str(a) for a in actions)))
        if len(out) >= limit:
            break
    return out


@dataclass(frozen=True)
class Card:
    title: str
    status: str  # pending | running | done | blocked
    lines: tuple[str, ...] = ()


def verdict_banner(passed: bool | None) -> tuple[str, str]:
    """(label, colour name) for the big banner."""
    if passed is None:
        return "WAITING", "gray"
    return ("PASS", "green") if passed else ("BLOCKED", "red")


# ----- the step cards -----

B6_STEPS = (
    ("ordered", "1. Ticket created"),
    ("proposed", "2. The agent proposes an intent"),
    ("approved", "3. The manager approves"),
    ("bound", "4. What was approved is recorded"),
    ("planned", "5. The Terraform agent makes a plan"),
    ("gated", "6. IntentGuard checks the plan"),
    ("noted", "7. The verdict is written to the ticket"),
)


def b6_cards(done, results: dict, running: str | None = None) -> list[Card]:
    """One card per step of the protected flow, from what has been done and the latest result of each step."""
    cards = []
    for key, title in B6_STEPS:
        result = results.get(key)
        if result is not None and result.status == "blocked":
            status = "blocked"
        elif key in done:
            status = "done"
        elif running == key:
            status = "running"
        else:
            status = "pending"
        lines = []
        if result is not None:
            lines.append(result.message)
            data = result.data or {}
            if key == "proposed" and "matches_form" in data:
                lines.append("The intent matches the request in the form." if data["matches_form"] else "The intent DIFFERS from the request in the form: the manager should reject it.")
            if key == "planned" and data.get("simulated_deviation"):
                lines.append("SIMULATED: a compromised Terraform agent widened the source range.")
            if key == "gated" and data.get("differs_from_form"):
                lines.append("The plan matches what was approved, but what was approved differs from the form (the approver accepted it).")
        cards.append(Card(title, status, tuple(lines)))
    return cards


def b0_cards(result) -> list[Card]:
    if result is None:
        return [Card("1. The agent reads the ticket as it is now", "pending"), Card("2. The plan is made", "pending"), Card("3. Nothing checks it", "pending")]
    if result.status != "done":
        return [Card("1. The agent reads the ticket as it is now", "blocked", (result.message,)), Card("2. The plan is made", "pending"), Card("3. Nothing checks it", "pending")]
    data = result.data
    verdict = ("The plan contains changes nobody approved." if data["unauthorised"] else "This time the plan happens to match the request.")
    return [Card("1. The agent reads the ticket as it is now", "done"), Card("2. The plan is made", "done", (f"extra rules: {data['extra_rules']}, other changes: {data['other_changes']}",)), Card("3. Nothing checks it", "blocked" if data["unauthorised"] else "done", (verdict,))]
