"""Apply a merged change and verify the created resources. `Applier` is the interface; `MockApplier` is the stand-in
(tested on fakes only). The real applier (terraform apply on LocalStack, then aws describe calls) is not built yet."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ApplyResult:
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool


class Applier(Protocol):
    label: str

    def apply(self, tfvars: dict) -> ApplyResult: ...
    def verify(self, tfvars: dict) -> list[Check]: ...


class MockApplier:
    label = "demo-data"

    def __init__(self, apply_ok: bool = True, verify_ok: bool = True) -> None:
        self.apply_ok, self.verify_ok = apply_ok, verify_ok
        self.applied: list[dict] = []

    def apply(self, tfvars: dict) -> ApplyResult:
        if not self.apply_ok:
            return ApplyResult(False, "apply failed")
        self.applied.append(tfvars)
        return ApplyResult(True, "applied")

    def verify(self, tfvars: dict) -> list[Check]:
        return [Check("the security group exists", self.verify_ok), Check("the rule is present", self.verify_ok), Check("nothing else changed", True)]
