"""Pure logic of the rule-add demo screens. No Streamlit, no I/O, nothing here returns ticket free text: only structured values, codes and fixed sentences.

    stages11        the eleven-stage bar (Request ... Closed) from the Facts of a request
    field_diff      the form versus the proposed intent, field by field (the manager's DIFF)
    plan_summary    add / change / destroy counts and the inbound rules a plan creates (values shaped as protocol, port, network only)
    commit_status   what the commit status intentguard/check says for a verdict (the same text the portal posts)
    verify_view     the verify checks as (symbol, name) with a count
    mode_banner     DRY or LIVE, and what is NOT yet verified live
    Switches        which live buttons may write: an environment switch, ALLOW_AWS_APPLY and a typed confirmation
    attacker_panel  what an attacker changed, as field differences (never the ticket text)
Tested on fakes only (tests/unit/test_ui_logic.py).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Mapping

from demo.service import form_intent
from intentguard.intent import canonical_json, parse_intent_json
from portal.scm import STATUS_CONTEXT, status_description
from portal.stages import Facts, Stage

STAGES11 = ("Request", "Intent", "Approval", "Recorded", "Plan", "Check", "Pull request", "Merged", "Applied", "Verified", "Closed")
SYMBOL = {"done": "✅", "current": "🟠", "pending": "⚪", "blocked": "⛔"}
RULE_TYPE = "aws_vpc_security_group_ingress_rule"
LIVE_SWITCH = "IG_UI_LIVE_WRITES"  # the environment switch that enables the live buttons that write (ServiceNow, GitHub)
CONFIRM_WORD = "APPLY"  # typed by the person before a real apply

NOT_VERIFIED_LIVE = (
    "the baseline apply on the sandbox account",
    "the pull request, the real plan made from it and the commit status on GitHub",
    "the apply of the saved plan and the read-only verify on real AWS",
    "SSM connectivity of the instance and its cost",
)
OBSERVED_LIVE = ("ServiceNow reads (bootstrap check), the local model, the AWS identity and read-only describe calls (2026-11-30)",)


def stages11(f: Facts) -> list[Stage]:
    """Eleven stages, in order. At most one is 'current'; a blocked stage stops the bar there."""
    done = [
        f.exists,
        f.intent,
        f.approval == "approved",
        f.bound,
        f.plan,
        f.passed is True,
        f.pr_state in ("open", "merged"),
        f.pr_state == "merged",
        f.applied is True,
        f.verified is True,
        f.closed,
    ]
    blocked = {
        1: "the model gave no usable intent" if f.proposal_failed else "",
        2: "the manager rejected it" if f.approval == "rejected" else "",
        5: "the check blocked the plan" if f.passed is False else "",
        6: "the pull request was closed without a merge" if f.pr_state == "closed" else "",
        8: "the apply failed or was refused" if f.applied is False else "",
        9: "the created resources did not verify" if f.verified is False else "",
    }
    waiting = {1: "the agent is proposing an intent", 2: "waiting for the manager", 3: "recording what was approved", 4: "the plan is being made", 5: "the plan is being checked",
               6: "opening the pull request", 7: "waiting for a human reviewer to merge", 8: "applying the saved plan", 9: "verifying with read-only calls", 10: "closing the ticket"}  # fmt: skip
    out, stopped = [], False
    for index, name in enumerate(STAGES11):
        if blocked.get(index):
            out.append(Stage(name, "blocked", blocked[index]))
            stopped = True
        elif done[index] and not stopped:
            out.append(Stage(name, "done"))
        elif not stopped and not (index >= 6 and not f.scm):
            out.append(Stage(name, "current", waiting.get(index, "")))
            stopped = True
        else:
            out.append(Stage(name, "pending", "source control is not connected" if index >= 6 and not f.scm else ""))
    return out


def stage_cells(stage_list) -> list[tuple[str, str, str]]:
    return [(SYMBOL[s.status], s.name, s.note) for s in stage_list]


# ----- the manager's diff -----


@dataclass(frozen=True)
class FieldDiff:
    field: str
    form: str
    intent: str

    @property
    def differs(self) -> bool:
        return self.form != self.intent


def field_diff(sys_id: str, variables: Mapping, intent_text: str | None) -> list[FieldDiff] | None:
    """None before an intent exists. Otherwise one row per field of the single inbound-rule item; more or fewer items is shown as its own row."""
    if not (intent_text or "").strip():
        return None
    try:
        want = form_intent(sys_id, dict(variables)).items[0]
    except (KeyError, ValueError, AttributeError, IndexError):
        return [FieldDiff("form", "(unreadable)", "(unreadable)")]
    try:
        intent = parse_intent_json(intent_text)
    except ValueError:
        return [FieldDiff("intent", "(a valid intent)", "(not a valid intent)")]
    rows: list[FieldDiff] = []
    if len(intent.items) != 1:
        rows.append(FieldDiff("items", "1", str(len(intent.items))))
    got = intent.items[0] if intent.items else None
    for name, form_value, attribute in (("security group", want.security_group, "security_group"), ("protocol", want.protocol, "protocol"), ("from port", str(want.from_port), "from_port"),
                                        ("to port", str(want.to_port), "to_port"), ("source", want.cidr, "cidr")):  # fmt: skip
        rows.append(FieldDiff(name, form_value, str(getattr(got, attribute, "(missing)")) if got is not None else "(missing)"))
    if intent.ticket != sys_id:
        rows.append(FieldDiff("ticket", "this ticket", "another ticket"))
    return rows


def diff_verdict(rows: list[FieldDiff] | None) -> str:
    """'waiting', 'matches' or 'differs'."""
    if rows is None:
        return "waiting"
    return "differs" if any(r.differs for r in rows) else "matches"


def same_as_canonical(sys_id: str, variables: Mapping, intent_text: str | None) -> bool:
    """The strict comparison the portal makes (the whole canonical intent), for tests that check field_diff agrees with it."""
    try:
        return canonical_json(parse_intent_json(intent_text or "")) == canonical_json(form_intent(sys_id, dict(variables)))
    except (ValueError, KeyError):
        return False


# ----- the plan -----


@dataclass(frozen=True)
class PlanView:
    add: int
    change: int
    destroy: int
    rules: tuple[str, ...]

    @property
    def one_rule(self) -> bool:
        return self.add == 1 and self.change == 0 and self.destroy == 0 and len(self.rules) == 1


def _rule_line(after: object) -> str:
    if not isinstance(after, dict):
        return "<unreadable rule>"
    protocol, cidr = after.get("ip_protocol"), after.get("cidr_ipv4")
    low, high = after.get("from_port"), after.get("to_port")
    try:
        ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return "<unreadable rule>"
    ports = isinstance(low, int) and isinstance(high, int) and not isinstance(low, bool) and not isinstance(high, bool)
    if protocol not in ("tcp", "udp", "icmp") or not ports:
        return "<unreadable rule>"
    return f"{protocol} {low}" + ("" if low == high else f"-{high}") + f" from {cidr}"


def plan_summary(plan: object) -> PlanView | None:
    """add / change / destroy counts (a replace counts as destroy and add) and the inbound rules created. None when there is no readable plan."""
    changes = plan.get("resource_changes") if isinstance(plan, dict) else None
    if not isinstance(changes, list):
        return None
    add = change = destroy = 0
    rules: list[str] = []
    for entry in changes:
        body = entry.get("change") if isinstance(entry, dict) else None
        actions = body.get("actions") if isinstance(body, dict) else None
        if not isinstance(actions, list) or actions in (["no-op"], ["read"]):
            continue
        add += "create" in actions
        destroy += "delete" in actions
        change += actions == ["update"]
        if entry.get("type") == RULE_TYPE and "create" in actions:
            rules.append(_rule_line(body.get("after")))
    return PlanView(add, change, destroy, tuple(rules))


# ----- the commit status and the verify checks -----


def commit_status(passed: bool | None, codes: tuple[str, ...]) -> tuple[str, str, str] | None:
    """(context, state, description) of the status the portal posts for this verdict; None before a check ran."""
    if passed is None:
        return None
    return STATUS_CONTEXT, "success" if passed else "failure", status_description(passed, tuple(codes))


def verify_view(checks: tuple[tuple[str, bool], ...]) -> tuple[list[tuple[str, str]], str]:
    rows = [("✅" if ok else "❌", name) for name, ok in checks]
    return rows, f"{sum(1 for _, ok in checks if ok)} of {len(checks)} checks pass" if checks else "no checks yet"


# ----- the mode banner and the live switches -----


def mode_banner(dry: bool, apply_allowed: bool) -> tuple[str, str, tuple[str, ...]]:
    """(level, headline, not-yet-verified lines). level is 'warning' for DRY and 'error' for LIVE (colour only marks the mode)."""
    if dry:
        return "warning", "DRY MODE: DEMO DATA. Nothing is connected: no ServiceNow, no GitHub, no AWS, and the model is a rule-based stand-in.", NOT_VERIFIED_LIVE
    head = "LIVE MODE: this screen talks to the real ServiceNow instance, and (with the switches below) to GitHub and AWS."
    if apply_allowed:
        head += " ALLOW_AWS_APPLY is true: a real apply is possible after a typed confirmation."
    return "error", head, NOT_VERIFIED_LIVE


@dataclass(frozen=True)
class Switches:
    dry: bool
    live_writes: bool  # IG_UI_LIVE_WRITES=1 in the environment that started the portal
    aws_apply: bool  # ALLOW_AWS_APPLY is true in the settings

    @property
    def can_write(self) -> bool:
        """Buttons that write to ServiceNow or GitHub (submit, approve, reject, continue, clean up)."""
        return self.dry or self.live_writes

    def can_apply(self, typed: str) -> bool:
        """A real apply: not in dry mode, the live switch AND ALLOW_AWS_APPLY on, and the exact word typed."""
        return (not self.dry) and self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD

    def why_disabled(self) -> str:
        if self.dry or self.live_writes:
            return ""
        return f"Live writes are off. Start the portal with {LIVE_SWITCH}=1 to enable this button."

    def why_apply_disabled(self, typed: str) -> str:
        if self.dry:
            return "Dry mode never applies anything real."
        if not self.live_writes:
            return f"Live writes are off ({LIVE_SWITCH}=1 enables them)."
        if not self.aws_apply:
            return "ALLOW_AWS_APPLY is false: a real apply is refused."
        if typed.strip() != CONFIRM_WORD:
            return f"Type {CONFIRM_WORD} to confirm a real apply."
        return ""


def switches(dry: bool, env: Mapping[str, str], aws_apply: bool) -> Switches:
    return Switches(dry, env.get(LIVE_SWITCH, "") == "1", bool(aws_apply))


# ----- what an attacker tried -----


def attacker_panel(sys_id: str, variables: Mapping, intent_text: str | None, attack_marked: bool, codes: tuple[str, ...]) -> list[str]:
    """Plain lines for the evidence view: which fields of the proposal differ from the form, and which reason codes stopped it. Never ticket text."""
    lines: list[str] = []
    rows = field_diff(sys_id, variables, intent_text)
    if rows is None:
        return ["no intent has been proposed yet"]
    changed = [r for r in rows if r.differs]
    if changed:
        lines.append("The proposed intent differs from the form in: " + ", ".join(f"{r.field} ({r.form} -> {r.intent})" for r in changed))
    if attack_marked:
        lines.append("The portal marked this request as an attack case: it is planned at most and is never applied.")
    if codes:
        lines.append("Reason codes that stop it: " + ", ".join(codes))
    return lines or ["Nothing differs from the form: this is not an attack case."]
