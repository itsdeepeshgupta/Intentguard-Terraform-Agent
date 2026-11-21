"""Strict identifier handling for the intent schema.

Every text value goes through the same steps, in this order:
  1. NFKC normalisation (so look-alike forms such as a full-width asterisk become what they really are),
  2. rejection of control, format (zero-width, bidi), surrogate, private-use and unassigned characters,
  3. rejection of wildcards,
  4. a strict per-kind regex.

Error messages never echo the input: it may be hostile text and can end up in logs or work notes.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Annotated

from pydantic import AfterValidator, Field

WILDCARDS = ("*", "?")

# Letters, digits and the few separators each kind really needs. Case is preserved.
PATTERNS = {
    "user": re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}"),
    "group": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "security_group": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"),  # logical name, e.g. sg-web
    "instance": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"),  # logical id, e.g. web-1
    "resource": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"),  # tagging target, logical id
    "bucket": re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"),  # dots left out on purpose
    "s3_prefix": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,7}/"),
    "tag_key": re.compile(r"[A-Za-z][A-Za-z0-9_.:/@+=-]{0,127}"),
    "tag_value": re.compile(r"[A-Za-z0-9_.:/@+=-]([A-Za-z0-9 _.:/@+=-]{0,126}[A-Za-z0-9_.:/@+=-])?"),
    "instance_type": re.compile(r"[a-z][a-z0-9]{0,15}\.[a-z0-9]{1,15}"),
    "cidr": re.compile(r"[0-9a-fA-F:.]{2,45}/[0-9]{1,3}"),
    "sys_id": re.compile(r"[0-9a-f]{32}"),
}


def sanitise(value: str, kind: str) -> str:
    """Normalise and check one text value. Raises ValueError (without echoing the input)."""
    text = unicodedata.normalize("NFKC", value)
    for char in text:
        if unicodedata.category(char).startswith("C"):
            raise ValueError(f"{kind}: control, zero-width or unassigned characters are not allowed")
    if any(w in text for w in WILDCARDS):
        raise ValueError(f"{kind}: wildcards are not allowed")
    if not PATTERNS[kind].fullmatch(text):
        raise ValueError(f"{kind}: not a valid {kind.replace('_', ' ')}")
    return text


def _validator(kind: str):
    def check(value: str) -> str:
        return sanitise(value, kind)

    return check


def identifier(kind: str) -> object:
    """An Annotated str type that is strict (no coercion) and sanitised as `kind`."""
    return Annotated[str, Field(strict=True), AfterValidator(_validator(kind))]
