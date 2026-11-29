"""Pure helpers for what the pages show. No Streamlit. Nothing here returns ticket free text."""

from __future__ import annotations

import json

from demo.service import form_intent
from intentguard.intent import canonical_json, parse_intent_json

ICONS = {"done": "✅", "current": "🟠", "pending": "⚪", "blocked": "⛔"}


def tfvars_diff(tfvars: dict | None) -> str:
    """The new variables file as a diff against an empty file (every line is an addition), for a code block in diff style."""
    if not tfvars:
        return ""
    return "\n".join("+ " + line for line in json.dumps(tfvars, indent=2, sort_keys=True).split("\n"))


def intent_lines(intent_text: str | None) -> list[str]:
    """One plain line per item of the stored intent; unparseable text gives a fixed message, never the text."""
    try:
        intent = parse_intent_json(intent_text or "")
    except ValueError:
        return ["(no valid intent yet)"]
    return [f"{i.security_group}   {i.protocol} {i.from_port}" + ("" if i.from_port == i.to_port else f"-{i.to_port}") + f"   from {i.cidr}" for i in intent.items]


def form_lines(variables: dict) -> list[str]:
    try:
        return [f"{variables['server']}   {variables['protocol'].lower()} {int(variables['port'])}   from {variables['source_ip_range']}"]
    except (KeyError, ValueError, AttributeError):
        return ["(the form could not be read)"]


def intent_matches_form(sys_id: str, variables: dict, intent_text: str | None) -> bool | None:
    """True or False once an intent exists; None before (nothing to compare)."""
    if not (intent_text or "").strip():
        return None
    try:
        return canonical_json(parse_intent_json(intent_text)) == canonical_json(form_intent(sys_id, variables))
    except (ValueError, KeyError):
        return False


def stage_cells(stage_list) -> list[tuple[str, str, str]]:
    """(icon, name, note) per stage for the stage bar."""
    return [(ICONS[s.status], s.name, s.note) for s in stage_list]
