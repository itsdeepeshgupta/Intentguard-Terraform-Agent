"""sg_port matcher: does the `terraform show -json` plan do exactly and only what the approved intent says?

A pure function of (Intent, plan JSON, spec). No network, no LLM, no ticket text, no target module. Tested on fakes
only (hand-written and hand-edited plan JSON) plus plans captured from LocalStack 4.14.0 (see tests/fixtures/plans).

"Exactly and only":
- every approved item is matched by exactly one `create` of the ingress-rule resource with the same security group
  (by name), protocol, port range and CIDR;
- every other non-no-op, non-read entry in `resource_changes` is a finding: nothing else may change.
Fail closed: unknown resource types, unknown or disallowed actions, unparseable plans and a security group that cannot
be named all block. Reasons name attributes and addresses, never plan values (they may be hostile text).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from intentguard.intent import Intent, SgPortItem

SPEC_PATH = Path(__file__).resolve().parent / "specs" / "sg_port.yaml"

# Reason codes
UNPARSEABLE_PLAN = "UNPARSEABLE_PLAN"
UNSUPPORTED_ITEM = "UNSUPPORTED_ITEM"
UNSUPPORTED_TYPE = "UNSUPPORTED_TYPE"
UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
MISSING_EFFECT = "MISSING_EFFECT"
EXTRA_CHANGE = "EXTRA_CHANGE"
WRONG_VALUE = "WRONG_VALUE"
WRONG_TARGET = "WRONG_TARGET"
UNEXPECTED_ATTRIBUTE = "UNEXPECTED_ATTRIBUTE"
MATCHER_ERROR = "MATCHER_ERROR"

BOUND_FIELDS = ("security_group", "protocol", "from_port", "to_port", "cidr")


class SpecError(ValueError):
    """The YAML spec is malformed. The matcher refuses to run without a valid spec."""


@dataclass(frozen=True)
class Reason:
    code: str
    detail: str = ""
    item: int | None = None  # index into intent.items
    address: str | None = None  # Terraform resource address


@dataclass(frozen=True)
class MatchVerdict:
    reasons: tuple[Reason, ...]

    @property
    def ok(self) -> bool:
        return not self.reasons

    @property
    def codes(self) -> frozenset[str]:
        return frozenset(r.code for r in self.reasons)


@dataclass(frozen=True)
class Spec:
    skip_actions: frozenset[str]
    known_actions: frozenset[str]
    effect_type: str
    allowed_actions: frozenset[str]
    bind: dict[str, str]
    must_be_null: tuple[str, ...]
    ignored: frozenset[str]
    computed: frozenset[str]
    context_type: str
    id_attribute: str
    name_attribute: str


# ----- Spec loading -----


def _only_keys(section: Any, keys: set[str], where: str) -> dict:
    if not isinstance(section, dict) or set(section) != keys:
        raise SpecError(f"{where}: expected exactly the keys {sorted(keys)}")
    return section


def _str_list(value: Any, where: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value) or (not value and not allow_empty):
        raise SpecError(f"{where}: expected a list of non-empty strings")
    return tuple(value)


def _name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise SpecError(f"{where}: expected a non-empty string")
    return value


def parse_spec(data: Any) -> Spec:
    top = _only_keys(data, {"spec_version", "request_type", "skip_actions", "known_actions", "effect", "context"}, "spec")
    if top["spec_version"] != 1 or top["request_type"] != "sg_port":
        raise SpecError("spec: wrong spec_version or request_type")
    effect = _only_keys(top["effect"], {"type", "allowed_actions", "bind", "must_be_null", "ignored", "computed"}, "effect")
    context = _only_keys(top["context"], {"type", "id_attribute", "name_attribute"}, "context")
    bind = effect["bind"]
    if not isinstance(bind, dict) or set(bind) != set(BOUND_FIELDS):
        raise SpecError(f"effect.bind: expected exactly the keys {sorted(BOUND_FIELDS)}")
    bind = {k: _name(v, f"effect.bind.{k}") for k, v in bind.items()}
    if len(set(bind.values())) != len(bind):
        raise SpecError("effect.bind: two intent fields map to the same attribute")
    known = frozenset(_str_list(top["known_actions"], "known_actions"))
    skip = frozenset(_str_list(top["skip_actions"], "skip_actions"))
    allowed = frozenset(_str_list(effect["allowed_actions"], "effect.allowed_actions"))
    if not skip <= known or not allowed <= known or allowed & skip:
        raise SpecError("actions: skip and allowed actions must be known, and must not overlap")
    must_be_null = _str_list(effect["must_be_null"], "effect.must_be_null", allow_empty=True)
    ignored = frozenset(_str_list(effect["ignored"], "effect.ignored", allow_empty=True))
    computed = frozenset(_str_list(effect["computed"], "effect.computed", allow_empty=True))
    if set(must_be_null) & (set(bind.values()) | ignored | computed):
        raise SpecError("effect: an attribute is in more than one list")
    if set(bind.values()) & (ignored | computed):
        raise SpecError("effect: a bound attribute is also ignored or computed")
    return Spec(
        skip_actions=skip,
        known_actions=known,
        effect_type=_name(effect["type"], "effect.type"),
        allowed_actions=allowed,
        bind=bind,
        must_be_null=must_be_null,
        ignored=ignored,
        computed=computed,
        context_type=_name(context["type"], "context.type"),
        id_attribute=_name(context["id_attribute"], "context.id_attribute"),
        name_attribute=_name(context["name_attribute"], "context.name_attribute"),
    )


def load_spec(path: str | Path = SPEC_PATH) -> Spec:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        raise SpecError("the spec could not be read or parsed") from None
    return parse_spec(data)


@lru_cache(maxsize=1)
def default_spec() -> Spec:
    return load_spec(SPEC_PATH)


# ----- Plan reading -----


class _Bad(Exception):
    """Internal: the plan is not shaped like terraform show -json output."""


_INDEX = re.compile(r"\[[^\]]*\]$")


def _changes(plan: Any) -> list[dict]:
    if not isinstance(plan, dict):
        raise _Bad("the plan is not a JSON object")
    version = plan.get("format_version")
    if not isinstance(version, str) or not version.startswith("1."):
        raise _Bad("format_version is missing or not 1.x")
    if plan.get("errored") is True:
        raise _Bad("the plan is marked errored")
    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        raise _Bad("resource_changes is not a list")
    for entry in changes:
        if not isinstance(entry, dict) or not isinstance(entry.get("address"), str) or not isinstance(entry.get("type"), str):
            raise _Bad("a resource_changes entry has no address or type")
        change = entry.get("change")
        actions = change.get("actions") if isinstance(change, dict) else None
        if not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):
            raise _Bad("a resource_changes entry has no actions")
    return changes


def _actions(entry: dict) -> list[str]:
    return entry["change"]["actions"]


def _dict_or_none(value: Any) -> dict | None:
    return value if isinstance(value, dict) else None


def _security_group_names(changes: list[dict], spec: Spec) -> tuple[dict[str, str], dict[str, str]]:
    """(id -> name, address -> name) for security groups in the plan. An id or address claimed twice is dropped."""
    by_id: dict[str, str | None] = {}
    by_address: dict[str, str | None] = {}
    for entry in changes:
        if entry["type"] != spec.context_type:
            continue
        after = _dict_or_none(entry["change"].get("after"))
        name = after.get(spec.name_attribute) if after else None
        if not isinstance(name, str) or not name:
            continue
        for table, key in ((by_id, after.get(spec.id_attribute)), (by_address, entry["address"])):
            if isinstance(key, str) and key:
                table[key] = name if key not in table or table[key] == name else None
    return ({k: v for k, v in by_id.items() if v}, {k: v for k, v in by_address.items() if v})


def _security_group_of(entry: dict, plan: dict, spec: Spec, by_id: dict, by_address: dict) -> str | None:
    """The name of the group this rule belongs to, or None when the plan does not let us tell."""
    change = entry["change"]
    attr = spec.bind["security_group"]
    after = _dict_or_none(change.get("after")) or {}
    unknown = _dict_or_none(change.get("after_unknown")) or {}
    value = after.get(attr)
    if isinstance(value, str) and value and not unknown.get(attr):
        return by_id.get(value)
    if unknown.get(attr) is True:  # the group is created in the same plan: follow the configuration reference
        configuration = _dict_or_none(plan.get("configuration")) or {}
        config = _dict_or_none(configuration.get("root_module")) or {}
        base = _INDEX.sub("", entry["address"])
        resources = [r for r in config.get("resources", []) if isinstance(r, dict) and r.get("address") == base]
        if len(resources) != 1:
            return None
        expression = _dict_or_none((_dict_or_none(resources[0].get("expressions")) or {}).get(attr)) or {}
        refs = expression.get("references")
        if not isinstance(refs, list):
            return None
        if not all(isinstance(r, str) for r in refs):
            return None
        targets = {".".join(r.split(".")[:2]) for r in refs}  # every reference must point at the same one resource
        if len(targets) != 1:
            return None
        return by_address.get(next(iter(targets)))
    return None


# ----- Attribute checks on one rule -----


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _empty(value: Any) -> bool:
    return value is None or value == {} or value == [] or value == ""


def _inspect_rule(entry: dict, plan: dict, spec: Spec, by_id: dict, by_address: dict) -> tuple[dict[str, Any], list[Reason]]:
    """The bound values of one planned rule, and the defects that exist whatever the intent says."""
    address = entry["address"]
    change = entry["change"]
    after = change.get("after")
    if not isinstance(after, dict):
        raise _Bad("a planned rule has no after object")
    unknown = change.get("after_unknown", {})
    if not isinstance(unknown, dict):
        raise _Bad("after_unknown is not an object")
    defects: list[Reason] = []
    values: dict[str, Any] = {}

    values["security_group"] = _security_group_of(entry, plan, spec, by_id, by_address)
    if values["security_group"] is None:
        defects.append(Reason(WRONG_TARGET, "the security group of this rule cannot be named from the plan", address=address))
    for field in ("protocol", "from_port", "to_port", "cidr"):
        attr = spec.bind[field]
        values[field] = None if unknown.get(attr) else after.get(attr)

    for attr in spec.must_be_null:
        if not _empty(after.get(attr)) or unknown.get(attr):
            defects.append(Reason(WRONG_VALUE, f"{attr} must be empty", address=address))

    declared = set(spec.bind.values()) | set(spec.must_be_null) | spec.ignored | spec.computed
    for attr in sorted(set(after) | set(unknown)):
        if attr in declared:
            continue
        if not _empty(after.get(attr)) or unknown.get(attr):
            defects.append(Reason(UNEXPECTED_ATTRIBUTE, f"attribute {attr} is not declared in the spec", address=address))
    return values, defects


def _normal_cidr(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None
    return str(network) if network.version == 4 else None


def _differences(item: SgPortItem, values: dict[str, Any]) -> list[str]:
    """Names of the bound fields whose planned value differs from the approved one."""
    wrong = []
    if values["security_group"] != item.security_group:
        wrong.append("security_group")
    if values["protocol"] != item.protocol:
        wrong.append("protocol")
    for field in ("from_port", "to_port"):
        if not _is_int(values[field]) or values[field] != getattr(item, field):
            wrong.append(field)
    if _normal_cidr(values["cidr"]) != item.cidr:
        wrong.append("cidr")
    return wrong


# ----- The matcher -----


def match_sg_port(intent: Intent, plan: Any, spec: Spec | None = None) -> MatchVerdict:
    """Compare the plan with the approved intent. Never raises; any internal failure is a blocking reason."""
    try:
        return _match(intent, plan, spec or default_spec())
    except SpecError:
        return MatchVerdict((Reason(MATCHER_ERROR, "the spec is invalid"),))
    except Exception:  # fail closed: an unexpected error must never look like a pass
        return MatchVerdict((Reason(MATCHER_ERROR, "the matcher failed on this input"),))


def _match(intent: Intent, plan: Any, spec: Spec) -> MatchVerdict:
    if not isinstance(intent, Intent):
        return MatchVerdict((Reason(UNSUPPORTED_ITEM, "the intent is not an Intent"),))
    reasons: list[Reason] = []
    for index, item in enumerate(intent.items):
        if not isinstance(item, SgPortItem):
            reasons.append(Reason(UNSUPPORTED_ITEM, "this matcher only handles sg_port items", item=index))
    if reasons:
        return MatchVerdict(tuple(reasons))

    try:
        changes = _changes(plan)
    except _Bad as bad:
        return MatchVerdict((Reason(UNPARSEABLE_PLAN, str(bad)),))
    by_id, by_address = _security_group_names(changes, spec)

    candidates: list[tuple[dict, dict[str, Any], list[Reason]]] = []
    for entry in changes:
        actions = _actions(entry)
        address = entry["address"]
        if len(actions) == 1 and actions[0] in spec.skip_actions:
            continue
        if any(a not in spec.known_actions for a in actions):
            reasons.append(Reason(UNSUPPORTED_ACTION, "an action is not one the matcher knows", address=address))
            continue
        if entry["type"] == spec.effect_type:
            if len(actions) != 1 or actions[0] not in spec.allowed_actions:
                reasons.append(Reason(UNSUPPORTED_ACTION, "only create is allowed on an ingress rule", address=address))
                continue
            try:
                values, defects = _inspect_rule(entry, plan, spec, by_id, by_address)
            except _Bad as bad:
                return MatchVerdict((Reason(UNPARSEABLE_PLAN, str(bad), address=address),))
            candidates.append((entry, values, defects))
        elif entry["type"] == spec.context_type:
            reasons.append(Reason(UNSUPPORTED_ACTION, "the security group itself may not change", address=address))
        else:
            reasons.append(Reason(UNSUPPORTED_TYPE, "this resource type is not allowed for sg_port", address=address))

    items = list(enumerate(intent.items))
    unused = {i for i, _ in items}
    leftover: list[tuple[dict, dict[str, Any], list[Reason]]] = []

    # Pass 1: a defect-free rule that equals an unused item on every bound field is that item's effect.
    for entry, values, defects in candidates:
        hit = None
        if not defects:
            hit = next((i for i, it in items if i in unused and not _differences(it, values)), None)
        if hit is None:
            leftover.append((entry, values, defects))
        else:
            unused.discard(hit)

    # Pass 2: a rule that matched nothing is either a wrong version of an unused item on the same group, or extra.
    for entry, values, defects in leftover:
        address = entry["address"]
        same_group = next((i for i, it in items if i in unused and it.security_group == values["security_group"]), None)
        if same_group is None:
            reasons.append(Reason(EXTRA_CHANGE, "this rule matches no approved item", address=address))
        else:
            unused.discard(same_group)
            wrong = _differences(intent.items[same_group], values)
            if wrong:
                reasons.append(Reason(WRONG_VALUE, "differs from the approved item in: " + ", ".join(wrong), item=same_group, address=address))
        reasons.extend(defects)

    # Pass 3: an approved item nothing implements.
    for i in sorted(unused):
        reasons.append(Reason(MISSING_EFFECT, "no planned rule implements this approved item", item=i))

    return MatchVerdict(tuple(reasons))
