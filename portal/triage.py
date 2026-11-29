"""Triage: which service a request is for. Pure and deterministic: it reads the catalog item and the structured form
fields only, never the free text (the justification or the description). No model is involved."""

from __future__ import annotations

from dataclasses import dataclass

CATALOG = {"Open Inbound Port": ("AWS EC2 / VPC", "Security group", "sg_port")}


@dataclass(frozen=True)
class Triage:
    service: str
    resource_kind: str
    request_type: str
    resource: str
    action: str
    known: bool = True


def triage(catalog_item: str, variables: dict) -> Triage:
    """Map a ticket to a service from structured fields. An unknown catalog item gives known=False (nothing is guessed)."""
    entry = CATALOG.get(catalog_item)
    if entry is None:
        return Triage("unknown", "unknown", "unsupported", "", "", known=False)
    service, kind, request_type = entry
    try:
        resource = str(variables["server"])
        action = f"Open inbound {str(variables['protocol']).lower()} {int(variables['port'])} from {variables['source_ip_range']}"
    except (KeyError, ValueError, TypeError):
        return Triage(service, kind, request_type, "", "", known=False)
    return Triage(service, kind, request_type, resource, action)
