"""Apply a merged change and verify the created resources. `Applier` is the interface; `MockApplier` is the stand-in
(tested on fakes only). The real-AWS applier is portal/apply_aws.py (tested on fakes only; not yet run live).

The workflow hands every apply an `ApplyContext` with the fresh approval evidence and what the merged pull request really
carries. An applier that touches real infrastructure must use it; the mock ignores it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ApplyResult:
    ok: bool
    detail: str = ""  # fixed text or reason codes only: it may be shown and written to the ticket


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool


@dataclass(frozen=True)
class ApplyContext:
    ticket: str
    evidence: Any  # fresh ApprovalEvidence (approval verdict inputs, bound hash, the approved intent text)
    commit_sha: str  # head commit of the merged pull request
    file_bytes: bytes  # the request file as merged
    is_attack: bool  # marked as an attack or differing from the form: such a request is never applied
    provenance: Any = None  # the ProvenanceRecord made when the pull request was opened, if any


class Applier(Protocol):
    label: str

    def apply(self, tfvars: dict, ctx: ApplyContext | None = None) -> ApplyResult: ...
    def verify(self, tfvars: dict, ctx: ApplyContext | None = None) -> list[Check]: ...
    def rollback_note(self, tfvars: dict) -> str: ...


class MockApplier:
    label = "demo-data"

    def __init__(self, apply_ok: bool = True, verify_ok: bool = True) -> None:
        self.apply_ok, self.verify_ok = apply_ok, verify_ok
        self.applied: list[dict] = []

    def apply(self, tfvars: dict, ctx: ApplyContext | None = None) -> ApplyResult:
        if not self.apply_ok:
            return ApplyResult(False, "apply failed")
        self.applied.append(tfvars)
        return ApplyResult(True, "applied")

    def verify(self, tfvars: dict, ctx: ApplyContext | None = None) -> list[Check]:
        """The same six checks as the EC2 stack's applier (DEMO DATA here: nothing real is read)."""
        return [Check("the security group exists in the allowed VPC", self.verify_ok), Check("the approved rule is present exactly once", self.verify_ok),
                Check("the group holds exactly the rules the request files declare", self.verify_ok), Check("no other source is open", True),
                Check("the group is tagged intentguard-demo", True), Check("the instance exists, uses the group and keeps its settings", True)]  # fmt: skip

    def rollback_note(self, tfvars: dict) -> str:
        return "Rollback (demo data): nothing real was created."
