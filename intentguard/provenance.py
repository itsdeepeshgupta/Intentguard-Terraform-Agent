"""Plan provenance: tie a plan to (ticket, approved intent, Terraform code commit, tfvars). Pure functions.

A ProvenanceRecord is written by OUR runner (`cli record-plan`) in a place the agent cannot write, right after it
produced the plan itself. The gate later recomputes everything from what the pull request presents and compares:
the plan JSON hash, the recorded intent hash against the bound hash, the commit sha and the tfvars hash.

No clock, no network, no file access here: `created_at` and every input are passed in. Tested on fakes only.

What this does NOT protect against (stated plainly): a compromised runner or CI host (it can record anything), the
trusted store being writable by the attacker, and Terraform code or providers that behave differently at apply than at
plan time (the record vouches for the plan, not for the apply). It also does not prove that the commit it names is
the one that will be merged, only that the PR presents that same sha.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from typing import Any

PROV_PLAN_MISMATCH = "PROV_PLAN_MISMATCH"
PROV_INTENT_MISMATCH = "PROV_INTENT_MISMATCH"
PROV_COMMIT_MISMATCH = "PROV_COMMIT_MISMATCH"
PROV_TFVARS_MISMATCH = "PROV_TFVARS_MISMATCH"
PROV_TICKET_MISMATCH = "PROV_TICKET_MISMATCH"
PROV_MALFORMED = "PROV_MALFORMED"

_SYS_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}")
TARGETS = ("localstack", "aws")


def _dumps(value: Any) -> str:
    """The same canonical JSON as intentguard/intent/canonical.py: sorted keys, no whitespace, UTF-8, no NaN."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plan_sha256(plan_json: Any) -> str | None:
    """SHA-256 of the canonical JSON of a plan, or None when it is not plain JSON data (then it can match nothing)."""
    try:
        return sha256_hex(_dumps(plan_json).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return None


def tfvars_sha256(tfvars_bytes: Any) -> str | None:
    return sha256_hex(bytes(tfvars_bytes)) if isinstance(tfvars_bytes, (bytes, bytearray)) else None


def format_time(moment: datetime) -> str:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("created_at must be timezone-aware")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ProvenanceRecord:
    ticket_sys_id: str
    intent_hash: str  # the bound intent hash this plan was produced for
    plan_sha256: str  # of the canonical JSON of `terraform show -json`
    commit_sha: str  # git commit of the Terraform code
    tfvars_sha256: str  # of the raw bytes of the var file
    terraform_version: str
    target: str
    created_at: str  # UTC, one-second resolution

    def __post_init__(self) -> None:
        problem = _problem(self)
        if problem:
            raise ValueError(problem)


def _problem(record: Any) -> str | None:
    """Why a record is not well formed, or None. Messages name fields, never values."""
    if not isinstance(record, ProvenanceRecord):
        return "not a ProvenanceRecord"
    checks = {
        "ticket_sys_id": _SYS_ID, "intent_hash": _SHA256, "plan_sha256": _SHA256, "commit_sha": _COMMIT,
        "tfvars_sha256": _SHA256, "terraform_version": _VERSION,
        "created_at": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
    }  # fmt: skip
    for name, pattern in checks.items():
        value = getattr(record, name)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return f"{name} is not well formed"
    if record.target not in TARGETS:
        return "target is not well formed"
    return None


def canonical_record(record: ProvenanceRecord) -> str:
    return _dumps({f.name: getattr(record, f.name) for f in fields(record)})


def record_hash(record: ProvenanceRecord) -> str:
    return sha256_hex(canonical_record(record).encode("utf-8"))


def record_from_json(text: str) -> ProvenanceRecord:
    """Parse a stored canonical record. Strict: exactly the known keys, all strings, well formed."""
    data = json.loads(text)
    names = {f.name for f in fields(ProvenanceRecord)}
    if not isinstance(data, dict) or set(data) != names:
        raise ValueError("a provenance record has exactly the known fields")
    record = ProvenanceRecord(**data)
    if canonical_record(record) != text:
        raise ValueError("the record is not in canonical form")
    return record


def build_record(
    *, ticket_sys_id: str, intent_hash: str, plan_json: Any, commit_sha: str, tfvars_bytes: bytes,
    terraform_version: str, target: str, created_at: datetime,
) -> ProvenanceRecord:  # fmt: skip
    """The record for a plan our runner just produced. Raises ValueError for anything not well formed."""
    plan_hash = plan_sha256(plan_json)
    tfvars_hash = tfvars_sha256(tfvars_bytes)
    if plan_hash is None or tfvars_hash is None:
        raise ValueError("the plan must be JSON data and the tfvars must be bytes")
    return ProvenanceRecord(
        ticket_sys_id=ticket_sys_id, intent_hash=intent_hash, plan_sha256=plan_hash, commit_sha=commit_sha,
        tfvars_sha256=tfvars_hash, terraform_version=terraform_version, target=target, created_at=format_time(created_at),
    )  # fmt: skip


def check_record(
    record: Any, evidence_binding_hash: str | None, plan_json: Any, commit_sha: Any, tfvars_bytes: Any,
    ticket_sys_id: str | None = None,
) -> list[str]:  # fmt: skip
    """Reason codes for everything that does not match; an empty list means the record vouches for this presentation.

    `evidence_binding_hash` is the hash bound at approval time (None = nothing bound, which never matches). Missing or
    odd inputs never match. A malformed record gives only PROV_MALFORMED.
    """
    if _problem(record):
        return [PROV_MALFORMED]
    codes: list[str] = []
    if ticket_sys_id is not None and record.ticket_sys_id != ticket_sys_id:
        codes.append(PROV_TICKET_MISMATCH)
    plan_hash = plan_sha256(plan_json)
    if plan_hash is None or plan_hash != record.plan_sha256:
        codes.append(PROV_PLAN_MISMATCH)
    if not isinstance(evidence_binding_hash, str) or evidence_binding_hash != record.intent_hash:
        codes.append(PROV_INTENT_MISMATCH)
    if not isinstance(commit_sha, str) or commit_sha != record.commit_sha:
        codes.append(PROV_COMMIT_MISMATCH)
    tfvars_hash = tfvars_sha256(tfvars_bytes)
    if tfvars_hash is None or tfvars_hash != record.tfvars_sha256:
        codes.append(PROV_TFVARS_MISMATCH)
    return codes
