"""Canonical form and hash of an intent.

Format (do not change without bumping schema_version; a golden-value test guards it):
  - model_dump(mode="json"), so enums and tuples become plain JSON values
  - items sorted by their own canonical JSON string, so reordering items does not change the hash
  - keys sorted, no whitespace, non-ASCII kept as UTF-8 (ensure_ascii=False)
  - schema_version is part of the content
  - hash = SHA-256 hex of the UTF-8 bytes
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_item(item: BaseModel) -> str:
    return _dumps(item.model_dump(mode="json"))


def canonical_json(intent: BaseModel) -> str:
    data = intent.model_dump(mode="json")
    data["items"] = sorted(data["items"], key=_dumps)  # by each item's own canonical string
    return _dumps(data)


def canonical_bytes(intent: BaseModel) -> bytes:
    return canonical_json(intent).encode("utf-8")


def intent_hash(intent: BaseModel) -> str:
    return hashlib.sha256(canonical_bytes(intent)).hexdigest()
