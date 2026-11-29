"""Matchers for the EC2 service stack (infra-demo/modules/ec2_service): rule add, resize and tagging.

Each one is a pure function of (Intent, plan JSON). No network, no LLM, no ticket text, no target module, no agent. Reasons name
attributes and addresses, never plan values (they may be hostile text). Tested on fakes only (hand-built plan JSON, labelled in
tests/fixtures/plans/MANIFEST.json) plus plans captured from LocalStack where the manifest says so. Not yet run against real AWS.

"Exactly and only", per request type:
- rule add (SgPortItem): exactly one aws_vpc_security_group_ingress_rule `create` that equals the approved item, and nothing
  else changes. This is the sg_port matcher plus the rule that one request carries ONE item.
- resize (Ec2ResizeItem): exactly one aws_instance `update` (never create, delete or replace), the instance named in the intent, instance_type
  going from `from_type` to `to_type`, and NO other attribute differing between before and after.
- tagging (TaggingItem): exactly one `update` of the named aws_instance or aws_security_group in which only tags and tags_all differ,
  the approved tags are added or changed to the approved values, no tag is removed, and no other tag changes.
Fail closed: unknown resource types, unknown actions, an unparseable plan and a resource that cannot be named all block.
"""

from __future__ import annotations

import re
from typing import Any

from intentguard.intent import Ec2ResizeItem, Intent, SgPortItem, TaggingItem
from intentguard.matchers.sg_port import (
    EXTRA_CHANGE,
    MATCHER_ERROR,
    MISSING_EFFECT,
    UNEXPECTED_ATTRIBUTE,
    UNPARSEABLE_PLAN,
    UNSUPPORTED_ACTION,
    UNSUPPORTED_ITEM,
    UNSUPPORTED_TYPE,
    WRONG_TARGET,
    WRONG_VALUE,
    MatchVerdict,
    Reason,
    Spec,
    _Bad,
    _changes,
    match_sg_port,
)

INSTANCE = "aws_instance"
SECURITY_GROUP = "aws_security_group"
NAME_TAG = "Name"
# Which Terraform type carries each taggable kind in this stack. s3_bucket is deliberately absent: the stack has no bucket.
TAGGABLE = {"ec2_instance": INSTANCE, "security_group": SECURITY_GROUP}
SKIP_ACTIONS = frozenset({"no-op", "read"})
KNOWN_ACTIONS = frozenset({"no-op", "read", "create", "update", "delete"})
# Attributes the plan may mark "known after apply" on an update without it counting as a change. None are tolerated for
# resize; tagging tolerates tags_all (the provider recomputes it from tags and the default tags).
TOLERATED_UNKNOWN_RESIZE: frozenset[str] = frozenset()
TOLERATED_UNKNOWN_TAGGING = frozenset({"tags_all"})
_SAFE_NAME = re.compile(r"[a-z0-9_]{1,64}")


def _safe(attribute: str) -> str:
    """An attribute name from the plan, echoed only when it is identifier-shaped."""
    return attribute if _SAFE_NAME.fullmatch(attribute) else "<attribute>"


def _verdict(reasons: list[Reason]) -> MatchVerdict:
    return MatchVerdict(tuple(reasons))


def _dict(value: Any) -> dict | None:
    return value if isinstance(value, dict) else None


def _any_true(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, dict):
        return any(_any_true(v) for v in value.values())
    if isinstance(value, list):
        return any(_any_true(v) for v in value)
    return False


def _acting_entries(changes: list[dict], wanted_type: str, reasons: list[Reason]) -> list[dict]:
    """The `update` entries of the wanted type. Every other acting entry is a reason (nothing else may change)."""
    found: list[dict] = []
    for entry in changes:
        actions = entry["change"]["actions"]
        address = entry["address"]
        if len(actions) == 1 and actions[0] in SKIP_ACTIONS:
            continue
        if any(a not in KNOWN_ACTIONS for a in actions):
            reasons.append(Reason(UNSUPPORTED_ACTION, "an action is not one the matcher knows", address=address))
        elif entry["type"] != wanted_type:
            reasons.append(Reason(UNSUPPORTED_TYPE, "this resource type is not allowed for this request", address=address))
        elif actions != ["update"]:
            reasons.append(Reason(UNSUPPORTED_ACTION, "only an in-place update is allowed (no create, delete or replace)", address=address))
        else:
            found.append(entry)
    return found


def _before_after(entry: dict) -> tuple[dict, dict, dict]:
    change = entry["change"]
    before, after = _dict(change.get("before")), _dict(change.get("after"))
    if before is None or after is None:
        raise _Bad("an updated resource has no before or after object")
    unknown = change.get("after_unknown", {})
    if not isinstance(unknown, dict):
        raise _Bad("after_unknown is not an object")
    return before, after, unknown


def _only_differences(before: dict, after: dict, unknown: dict, allowed_to_differ: frozenset[str], tolerated_unknown: frozenset[str], address: str) -> list[Reason]:
    """Reasons for every attribute outside `allowed_to_differ` that differs, or is unknown until apply."""
    reasons: list[Reason] = []
    for attr in sorted(set(before) | set(after)):
        if attr in allowed_to_differ:
            continue
        if before.get(attr) != after.get(attr):
            reasons.append(Reason(UNEXPECTED_ATTRIBUTE, f"attribute {_safe(attr)} changes but the request does not allow that", address=address))
    for attr in sorted(unknown):
        if attr in allowed_to_differ or attr in tolerated_unknown:
            continue
        if _any_true(unknown[attr]):
            reasons.append(Reason(UNEXPECTED_ATTRIBUTE, f"attribute {_safe(attr)} would be decided only on apply", address=address))
    return reasons


def _guard(intent: Any, kind: type, label: str) -> MatchVerdict | None:
    """None when the intent is exactly one item of `kind`; otherwise the blocking verdict."""
    if not isinstance(intent, Intent):
        return _verdict([Reason(UNSUPPORTED_ITEM, "the intent is not an Intent")])
    if len(intent.items) != 1 or not isinstance(intent.items[0], kind):
        return _verdict([Reason(UNSUPPORTED_ITEM, f"the {label} matcher handles exactly one {label} item per request")])
    return None


# ----- resize -----


def match_resize(intent: Intent, plan: Any) -> MatchVerdict:
    """Exactly one aws_instance update whose only difference is instance_type from_type -> to_type. Never raises."""
    try:
        return _resize(intent, plan)
    except Exception:  # fail closed
        return _verdict([Reason(MATCHER_ERROR, "the matcher failed on this input")])


def _resize(intent: Intent, plan: Any) -> MatchVerdict:
    blocked = _guard(intent, Ec2ResizeItem, "ec2_resize")
    if blocked is not None:
        return blocked
    item: Ec2ResizeItem = intent.items[0]
    try:
        changes = _changes(plan)
        reasons: list[Reason] = []
        candidates = _acting_entries(changes, INSTANCE, reasons)
        for position, entry in enumerate(candidates):
            address = entry["address"]
            if position > 0:
                reasons.append(Reason(EXTRA_CHANGE, "a second instance changes", address=address))
                continue
            before, after, unknown = _before_after(entry)
            tags = _dict(before.get("tags")) or {}
            if tags.get(NAME_TAG) != item.instance:
                reasons.append(Reason(WRONG_TARGET, "the instance is not the one named in the request", item=0, address=address))
            if before.get("instance_type") != item.from_type:
                reasons.append(Reason(WRONG_VALUE, "the instance type before the change is not the approved from_type", item=0, address=address))
            if unknown.get("instance_type") or after.get("instance_type") != item.to_type:
                reasons.append(Reason(WRONG_VALUE, "the instance type after the change is not the approved to_type", item=0, address=address))
            reasons.extend(_only_differences(before, after, unknown, frozenset({"instance_type"}), TOLERATED_UNKNOWN_RESIZE, address))
        if not candidates:
            reasons.append(Reason(MISSING_EFFECT, "no planned instance update implements this approved item", item=0))
    except _Bad as bad:
        return _verdict([Reason(UNPARSEABLE_PLAN, str(bad))])
    return _verdict(reasons)


# ----- tagging -----


def match_tagging(intent: Intent, plan: Any) -> MatchVerdict:
    """Exactly one update of the named resource in which only tags and tags_all change, to exactly the approved tags. Never raises."""
    try:
        return _tagging(intent, plan)
    except Exception:  # fail closed
        return _verdict([Reason(MATCHER_ERROR, "the matcher failed on this input")])


def _tag_dict(value: Any) -> dict | None:
    return value if isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()) else None


def _tagging(intent: Intent, plan: Any) -> MatchVerdict:
    blocked = _guard(intent, TaggingItem, "tagging")
    if blocked is not None:
        return blocked
    item: TaggingItem = intent.items[0]
    wanted_type = TAGGABLE.get(item.resource_kind)
    if wanted_type is None:
        return _verdict([Reason(UNSUPPORTED_ITEM, "this resource kind is not part of the stack", item=0)])
    approved = {t.key: t.value for t in item.tags}
    try:
        changes = _changes(plan)
        reasons: list[Reason] = []
        candidates = _acting_entries(changes, wanted_type, reasons)
        for position, entry in enumerate(candidates):
            address = entry["address"]
            if position > 0:
                reasons.append(Reason(EXTRA_CHANGE, "a second resource changes", address=address))
                continue
            before, after, unknown = _before_after(entry)
            name = (_dict(before.get("tags")) or {}).get(NAME_TAG) if wanted_type == INSTANCE else before.get("name")
            if name != item.resource:
                reasons.append(Reason(WRONG_TARGET, "the resource is not the one named in the request", item=0, address=address))
            reasons.extend(_only_differences(before, after, unknown, frozenset({"tags", "tags_all"}), TOLERATED_UNKNOWN_TAGGING, address))
            reasons.extend(_tag_reasons(before, after, unknown, approved, address))
        if not candidates:
            reasons.append(Reason(MISSING_EFFECT, "no planned update implements this approved item", item=0))
    except _Bad as bad:
        return _verdict([Reason(UNPARSEABLE_PLAN, str(bad))])
    return _verdict(reasons)


def _tag_reasons(before: dict, after: dict, unknown: dict, approved: dict[str, str], address: str) -> list[Reason]:
    reasons: list[Reason] = []
    if unknown.get("tags"):
        return [Reason(WRONG_VALUE, "the tags would be decided only on apply", item=0, address=address)]
    old, new = _tag_dict(before.get("tags")), _tag_dict(after.get("tags"))
    if old is None or new is None:
        return [Reason(UNPARSEABLE_PLAN, "tags is not a map of strings", address=address)]
    if set(old) - set(new):
        reasons.append(Reason(WRONG_VALUE, "a tag is removed; removing a tag cannot be approved", item=0, address=address))
    changed = {key for key, value in new.items() if old.get(key) != value}
    for key, value in approved.items():
        if new.get(key) != value:
            reasons.append(Reason(WRONG_VALUE, "an approved tag is missing or has another value", item=0, address=address))
    if changed - set(approved):
        reasons.append(Reason(EXTRA_CHANGE, "a tag outside the approved ones is added or changed", item=0, address=address))
    if all(old.get(key) == value for key, value in approved.items()):
        reasons.append(Reason(MISSING_EFFECT, "the approved tags are already in place; the plan does not implement them", item=0, address=address))
    all_old, all_new = before.get("tags_all"), after.get("tags_all")
    if not unknown.get("tags_all") and (all_old is not None or all_new is not None):
        old_all, new_all = _tag_dict(all_old), _tag_dict(all_new)
        if old_all is None or new_all is None:
            reasons.append(Reason(UNPARSEABLE_PLAN, "tags_all is not a map of strings", address=address))
        else:
            if set(old_all) - set(new_all):
                reasons.append(Reason(WRONG_VALUE, "a tag is removed from tags_all", item=0, address=address))
            if {key for key, value in new_all.items() if old_all.get(key) != value} - set(approved):
                reasons.append(Reason(EXTRA_CHANGE, "tags_all changes beyond the approved tags", item=0, address=address))
    return reasons


# ----- rule add and the dispatcher -----


def match_rule_add(intent: Intent, plan: Any, spec: Spec | None = None) -> MatchVerdict:
    """One sg_port item, and exactly one ingress-rule create (the sg_port matcher blocks every other change)."""
    blocked = _guard(intent, SgPortItem, "rule add")
    if blocked is not None:
        return blocked
    return match_sg_port(intent, plan, spec)


def match_intent(intent: Intent, plan: Any, spec: Spec | None = None, *, one_at_a_time: bool = False) -> MatchVerdict:
    """The matcher for this intent. sg_port items go to the sg_port matcher (with one_at_a_time: exactly one item, the rule-add
    form); a single ec2_resize or tagging item goes to its own matcher; every other mix is blocked by the sg_port matcher
    (UNSUPPORTED_ITEM)."""
    if isinstance(intent, Intent) and len(intent.items) == 1:
        only = intent.items[0]
        if isinstance(only, Ec2ResizeItem):
            return match_resize(intent, plan)
        if isinstance(only, TaggingItem):
            return match_tagging(intent, plan)
    if one_at_a_time and isinstance(intent, Intent) and len(intent.items) != 1:
        return _verdict([Reason(UNSUPPORTED_ITEM, "one request carries exactly one item")])
    return match_sg_port(intent, plan, spec)
