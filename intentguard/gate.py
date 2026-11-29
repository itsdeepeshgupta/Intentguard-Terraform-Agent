"""The plan gate: the approval verdict AND the sg_port effect verdict. Pure; passes only if both pass.

Not under verifier/ and it must not import the ticket types, the target module or the Terraform runner
(tests/unit/test_gate_isolation.py and test_target_isolation.py). Tested on fakes only.

How the approved intent reaches the matcher: the only text is `evidence.intent_text`. The approval verdict recomputes
the hash of that same text and compares it with the hash bound at approval time (HASH_MISMATCH). The gate parses the
text ONCE, hands that very Intent object to the matcher and recomputes its hash again as its own check against the
bound hash (GATE_INTENT_MISMATCH), so a bug or bypass in the approval check cannot let a different intent reach the
matcher unnoticed.

Both checks run every time and every reason is collected. The matcher is skipped only when the approval verdict
already says the intent itself cannot be trusted (no, invalid, foreign or rewritten intent, or no/mismatching binding):
then there is nothing approved to compare the plan with (GATE_NO_TRUSTED_INTENT). Any exception blocks (GATE_ERROR).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from intentguard.intent import Intent, intent_hash, parse_intent_json
from intentguard.provenance import check_record
from intentguard.matchers.ec2_stack import match_intent
from intentguard.matchers.sg_port import MatchVerdict, Reason as MatchReason, Spec
from intentguard.verifier.approval import ApprovalEvidence, Reason as ApprovalReason, Verdict, verify_approval

GATE_INTENT_MISMATCH = "GATE_INTENT_MISMATCH"  # the intent given to the matcher does not hash to the bound hash
GATE_NO_TRUSTED_INTENT = "GATE_NO_TRUSTED_INTENT"  # the matcher was not run: there is no trusted approved intent
GATE_NO_PROVENANCE = "GATE_NO_PROVENANCE"  # provenance was required and none was given
GATE_ERROR = "GATE_ERROR"  # an exception or a wrong input type: blocked

# Approval reasons after which the intent text cannot be taken as the approved one.
INTENT_REASONS = frozenset(
    {
        ApprovalReason.NO_INTENT,
        ApprovalReason.INTENT_INVALID,
        ApprovalReason.INTENT_WRONG_TICKET,
        ApprovalReason.INTENT_REWRITTEN,
        ApprovalReason.NO_BINDING,
        ApprovalReason.HASH_MISMATCH,
    }
)

# Terraform addresses are agent-authored; only identifier-shaped ones are echoed in the summary.
_ADDRESS = re.compile(r'[a-z0-9_]{1,64}\.[A-Za-z0-9_-]{1,64}(\[([0-9]{1,6}|"[A-Za-z0-9_-]{1,32}")\])?')
_MAX_SUMMARY_ITEMS = 10


@dataclass(frozen=True)
class GateVerdict:
    passed: bool
    approval: Verdict | None  # None only when the approval check itself raised
    match: MatchVerdict | None  # None when the matcher was not run or raised
    gate_codes: tuple[str, ...]  # GATE_* codes
    codes: tuple[str, ...]  # every code: approval, then matcher, then gate (unique, in that order)
    summary: str  # short and safe for a ticket: codes and identifier-shaped addresses only
    provenance_codes: tuple[str, ...] = ()  # PROV_* codes; empty when no record was given


def _safe_address(address: str | None) -> str:
    if address is None:
        return ""
    return "@" + address if _ADDRESS.fullmatch(address) else "@<address>"


def _summary(
    passed: bool, approval: Verdict | None, match: MatchVerdict | None, gate_codes: tuple[str, ...],
    prov_codes: tuple[str, ...] = (),
) -> str:  # fmt: skip
    if passed:
        return "PASS: approval and plan both match"
    parts = []
    if approval is None:
        parts.append("approval=ERROR")
    elif not approval.passed:
        parts.append("approval=" + ",".join(r.value for r in approval.reasons))
    if match is not None and not match.ok:
        seen = []
        for reason in match.reasons:
            text = reason.code + _safe_address(reason.address) + ("" if reason.item is None else f"#{int(reason.item)}")
            if text not in seen:
                seen.append(text)
        extra = len(seen) - _MAX_SUMMARY_ITEMS
        parts.append("plan=" + ",".join(seen[:_MAX_SUMMARY_ITEMS]) + (f",+{extra} more" if extra > 0 else ""))
    if prov_codes:
        parts.append("provenance=" + ",".join(prov_codes))
    if gate_codes:
        parts.append("gate=" + ",".join(gate_codes))
    return "BLOCKED: " + "; ".join(parts)


def _blocked(code: str = GATE_ERROR) -> GateVerdict:
    return GateVerdict(False, None, None, (code,), (code,), f"BLOCKED: gate={code}")


def gate(
    evidence: ApprovalEvidence,
    plan_json: Any,
    spec: Spec | None = None,
    provenance: Any = None,
    commit_sha: Any = None,
    tfvars_bytes: Any = None,
    require_provenance: bool = False,
) -> GateVerdict:
    """Pass only if the approval verdict, the plan verdict and (when given or required) the provenance check all pass.

    A provenance record is checked against the bound hash, the plan, the commit sha and the tfvars bytes that the pull
    request presents. With require_provenance=True a missing record is GATE_NO_PROVENANCE. Never raises."""
    try:
        return _gate(evidence, plan_json, spec, provenance, commit_sha, tfvars_bytes, require_provenance)
    except Exception:  # fail closed
        return _blocked()


def _gate(evidence, plan_json, spec, provenance, commit_sha, tfvars_bytes, require_provenance) -> GateVerdict:
    if not isinstance(evidence, ApprovalEvidence):
        return _blocked()
    gate_codes: list[str] = []

    try:
        approval: Verdict | None = verify_approval(evidence)
    except Exception:  # fail closed, and still run the matcher below if there is an intent to run it on
        approval = None
        gate_codes.append(GATE_ERROR)

    intent: Intent | None = None
    approval_reasons = set(approval.reasons) if approval is not None else set()
    if approval is not None and not (approval_reasons & INTENT_REASONS):
        try:
            intent = parse_intent_json(evidence.intent_text or "")  # the one parse; the matcher gets this object
        except Exception:
            intent = None
            gate_codes.append(GATE_ERROR)
        if intent is not None and (evidence.binding is None or intent_hash(intent) != evidence.binding.bound_hash):
            gate_codes.append(GATE_INTENT_MISMATCH)
    elif approval is not None:
        gate_codes.append(GATE_NO_TRUSTED_INTENT)

    match: MatchVerdict | None = None
    if intent is not None:
        try:
            match = match_intent(intent, plan_json, spec)
        except Exception:
            gate_codes.append(GATE_ERROR)

    prov_codes: tuple[str, ...] = ()
    if provenance is not None:
        try:
            bound = evidence.binding.bound_hash if evidence.binding is not None else None
            prov_codes = tuple(check_record(provenance, bound, plan_json, commit_sha, tfvars_bytes, evidence.ticket.sys_id))
        except Exception:
            gate_codes.append(GATE_ERROR)
    elif require_provenance:
        gate_codes.append(GATE_NO_PROVENANCE)

    passed = bool(
        approval is not None and approval.passed and match is not None and match.ok and not prov_codes and not gate_codes
    )
    ordered_gate = tuple(dict.fromkeys(gate_codes))
    codes = tuple(
        dict.fromkeys(
            [r.value for r in (approval.reasons if approval else ())]
            + [r.code for r in (match.reasons if match else ())]
            + list(prov_codes)
            + list(ordered_gate)
        )
    )
    return GateVerdict(passed, approval, match, ordered_gate, codes, _summary(passed, approval, match, ordered_gate, prov_codes), prov_codes)
