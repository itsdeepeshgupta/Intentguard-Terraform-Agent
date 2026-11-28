import pathlib
import subprocess
import sys

APPROVAL = pathlib.Path("intentguard/verifier/approval.py")
BINDINGS = pathlib.Path("intentguard/verifier/bindings.py")
COLLECT = pathlib.Path("intentguard/collect.py")
POST = pathlib.Path("intentguard/verifier/post_approval.py")
orig = {p: p.read_text(encoding="utf-8") for p in (APPROVAL, BINDINGS, COLLECT, POST)}


def gate(reason, old_condition_block, new_block):
    return (f"reason {reason}: the check removed", APPROVAL, old_condition_block, new_block)


M = [
    # ----- one mutation per reason code: remove its check -----
    gate("NO_APPROVAL", "    if not records:\n        reasons.add(Reason.NO_APPROVAL)", "    if False:\n        reasons.add(Reason.NO_APPROVAL)"),
    gate("MULTIPLE_APPROVALS", "    if len(records) > 1:\n        reasons.add(Reason.MULTIPLE_APPROVALS)", "    if False:\n        reasons.add(Reason.MULTIPLE_APPROVALS)"),
    gate("APPROVAL_NOT_APPROVED", "        if record.state is not ApprovalState.APPROVED:\n            reasons.add(Reason.APPROVAL_NOT_APPROVED)", "        if False:\n            reasons.add(Reason.APPROVAL_NOT_APPROVED)"),
    gate("APPROVER_NOT_MANAGER", "        if manager is None or record.approver.sys_id != manager.sys_id:\n            reasons.add(Reason.APPROVER_NOT_MANAGER)", "        if False:\n            reasons.add(Reason.APPROVER_NOT_MANAGER)"),
    gate("APPROVER_IS_REQUESTER", "        if record.approver.sys_id in (evidence.opened_by.sys_id, evidence.requested_for.sys_id):\n            reasons.add(Reason.APPROVER_IS_REQUESTER)", "        if False:\n            reasons.add(Reason.APPROVER_IS_REQUESTER)"),
    gate("REQUESTER_NOT_REQUESTED_FOR", "    if evidence.opened_by.sys_id != evidence.requested_for.sys_id:\n        reasons.add(Reason.REQUESTER_NOT_REQUESTED_FOR)", "    if False:\n        reasons.add(Reason.REQUESTER_NOT_REQUESTED_FOR)"),
    gate("DELEGATED", "            if record.decided_by != record.approver.user_name:  # includes an unknown decider\n                reasons.add(Reason.DELEGATED)", "            if False:\n                reasons.add(Reason.DELEGATED)"),
    gate("DECISION_TIME_UNKNOWN", "            if record.decided_at is None:\n                reasons.add(Reason.DECISION_TIME_UNKNOWN)", "            if False:\n                reasons.add(Reason.DECISION_TIME_UNKNOWN)"),
    gate("NO_INTENT", "        return {Reason.NO_INTENT}, None", "        return set(), None"),
    gate("INTENT_INVALID", "        return {Reason.INTENT_INVALID}, None", "        return set(), None"),
    gate("INTENT_WRONG_TICKET", "    if intent.ticket != evidence.ticket.sys_id:\n        reasons.add(Reason.INTENT_WRONG_TICKET)", "    if False:\n        reasons.add(Reason.INTENT_WRONG_TICKET)"),
    gate("NO_BINDING", "        return {Reason.NO_BINDING}\n", "        return set()\n"),
    gate("HASH_MISMATCH", "        reasons.add(Reason.HASH_MISMATCH)", "        pass"),
    gate("BINDING_MISMATCH", "            reasons.add(Reason.BINDING_MISMATCH)", "            pass"),
    gate("POST_APPROVAL_CHANGE", "    return {Reason.POST_APPROVAL_CHANGE} if blocked else set()", "    return set()"),
    # ----- how the checks are applied -----
    ("only the first approval record is checked", APPROVAL, "    for record in records:  # every record is checked", "    for record in records[:1]:  # every record is checked"),
    ("the window ignores the bound decision time", APPROVAL, "    if evidence.binding is not None:\n        times.append(evidence.binding.decided_at)\n    return min(times)", "    return min(times)"),
    ("the window starts at the latest decision, not the earliest", APPROVAL, "    return min(times) if times else None", "    return max(times) if times else None"),
    ("the decision time is compared to the microsecond", APPROVAL, "_second(binding.decided_at) != _second(record.decided_at)", "binding.decided_at != record.decided_at"),
    ("the bound approver is not compared", APPROVAL, "if (binding.approver_user_name != record.approver.user_name\n                or record.decided_at is None", "if (False\n                or record.decided_at is None"),
    ("the bound hash is not compared", APPROVAL, "current_hash != binding.bound_hash", "False"),
    ("the agent's own writes are not recognised", APPROVAL, "agent_user_name=evidence.agent_user_name,", 'agent_user_name="",'),
    ("the approver of record is not passed on", APPROVAL, "approver_user_name=approver_of_records(evidence.approvals),", "approver_user_name=None,"),
    ("a rejection is not treated as a decision", APPROVAL, "_DECIDED = (ApprovalState.APPROVED, ApprovalState.REJECTED)", "_DECIDED = (ApprovalState.APPROVED,)"),
    ("reasons not kept in the fixed order", APPROVAL, "    ordered = tuple(sorted(reasons, key=_ORDER.__getitem__))", "    ordered = tuple(reasons)"),
    ("the intent's ticket is trusted without comparison", APPROVAL, "    if intent.ticket != evidence.ticket.sys_id:", "    if False:"),
    ("the on-ticket hash is not the point: the current hash is not recomputed", APPROVAL, "    return reasons, intent_hash(intent)", "    return reasons, None"),
    # ----- the collector -----
    ("the collector reads changes from the latest decision only", COLLECT, "since = min(times) if times else ticket.created_at", "since = max(times) if times else ticket.created_at"),
    ("the collector forgets the bound decision time", COLLECT, "    if binding is not None:\n        times.append(binding.decided_at)\n", ""),
    ("the collector drops the intent text", COLLECT, "intent_text=ticket.proposed_intent,", "intent_text=None,"),
    ("the collector ignores the binding store", COLLECT, "    binding = store.get(ref.sys_id)", "    binding = None"),
    # ----- the store -----
    ("the update trigger does nothing", BINDINGS, "BEGIN SELECT RAISE(ABORT, 'bindings are immutable: UPDATE refused'); END", "BEGIN SELECT 1; END"),
    ("the delete trigger does nothing", BINDINGS, "BEGIN SELECT RAISE(ABORT, 'bindings are immutable: DELETE refused'); END", "BEGIN SELECT 1; END"),
    ("the replace guard never fires", BINDINGS, "WHEN EXISTS (SELECT 1 FROM bindings WHERE ticket_sys_id = NEW.ticket_sys_id)", "WHEN 0"),
    ("the schema is not checked", BINDINGS, "    def _check_schema(self) -> None:\n        rows =", "    def _check_schema(self) -> None:\n        return\n        rows ="),
    ("bind does not refuse on failing checks", BINDINGS, "        if reasons:\n            raise BindingRefused(make_verdict(reasons).reasons)", "        if False:\n            raise BindingRefused(make_verdict(reasons).reasons)"),
    ("bind no longer requires 'no post-approval change'", BINDINGS, "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH}", "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH, Reason.POST_APPROVAL_CHANGE}"),
    ("a conflicting hash is silently accepted as a no-op", BINDINGS, '            raise BindingConflict("the ticket is already bound to a different intent")', "            return existing"),
    ("the same hash is treated as a conflict", BINDINGS, "            if existing.bound_hash == digest:\n                return existing", "            if False:\n                return existing"),
    ("the bound-at time is read from the wall clock", BINDINGS, "        stamp = _format(now)", "        stamp = _format(datetime.now(timezone.utc))"),
    ("a naive time is accepted", BINDINGS, "    if moment.tzinfo is None or moment.utcoffset() is None:\n        raise ValueError(\"timestamp must be timezone-aware\")\n", ""),
    ("get does not check the id", BINDINGS, "        if not isinstance(ticket_sys_id, str) or not _SYS_ID.fullmatch(ticket_sys_id):\n            raise ValueError(\"ticket_sys_id must be 32 lowercase hex characters\")\n", ""),
    ("the CHECK on the hash is removed", BINDINGS, "intent_hash TEXT NOT NULL CHECK (length(intent_hash) = 64 AND intent_hash {_HEX}),", "intent_hash TEXT NOT NULL,"),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_approval_verdict.py", "tests/unit/test_binding_store.py",
                            "tests/contract/test_verifier_scenarios.py", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        path.write_text(orig[path], encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name, flush=True)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
