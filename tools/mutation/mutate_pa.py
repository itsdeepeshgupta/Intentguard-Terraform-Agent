import pathlib
import subprocess
import sys

t = pathlib.Path("intentguard/verifier/post_approval.py")
orig = t.read_text(encoding="utf-8")
M = {
    "widen a triple: approval_source also for system": (
        '    AllowedBookkeeping("sysapproval_approver", "approval_source", ActorKind.APPROVER_OF_RECORD),\n',
        '    AllowedBookkeeping("sysapproval_approver", "approval_source", ActorKind.APPROVER_OF_RECORD),\n    AllowedBookkeeping("sysapproval_approver", "approval_source", ActorKind.SYSTEM),\n'),
    "widen a triple: add u_proposed_intent for the approver": (
        '    AllowedBookkeeping("sc_req_item", "approval_set", ActorKind.SYSTEM),\n',
        '    AllowedBookkeeping("sc_req_item", "approval_set", ActorKind.SYSTEM),\n    AllowedBookkeeping("sc_req_item", "u_proposed_intent", ActorKind.APPROVER_OF_RECORD),\n'),
    "ignore the actor (any user matches the system triples)": (
        "    if event.by == SYSTEM_USER:\n        actor = ActorKind.SYSTEM\n    elif approver_user_name is not None and event.by == approver_user_name:\n        actor = ActorKind.APPROVER_OF_RECORD\n    else:\n        return False\n    return AllowedBookkeeping(event.table, event.field, actor) in POST_APPROVAL_ALLOWLIST",
        "    return any(a.table == event.table and a.field == event.field for a in POST_APPROVAL_ALLOWLIST)"),
    "ignore the table": (
        "    return AllowedBookkeeping(event.table, event.field, actor) in POST_APPROVAL_ALLOWLIST",
        "    return any(a.field == event.field and a.actor is actor for a in POST_APPROVAL_ALLOWLIST)"),
    "approver matched case-insensitively": (
        "event.by == approver_user_name:", "event.by.lower() == approver_user_name.lower():"),
    "system matched after trimming": (
        "    if event.by == SYSTEM_USER:", "    if event.by.strip().lower() == SYSTEM_USER:"),
    "kind guard removed": (
        "    if event.kind not in IGNORABLE_KINDS or not event.field:", "    if not event.field:"),
    "before the decision also ignored/included": (
        "    return _second(event.at) >= _second(decided_at)", "    return _second(event.at) > _second(decided_at)"),
    "same second not counted as after for events (blocking)": (
        "        if is_after_decision(e, decided_at)\n", "        if True\n"),
    "agent exclusion widened to every agent field": (
        "    return event.kind is ChangeKind.FIELD and (event.table, event.field or \"\") in AGENT_OWNED_FIELDS",
        "    return event.kind is ChangeKind.FIELD"),
    "agent exclusion ignores who wrote": (
        "    if event.by != agent_user_name:\n        return False\n", ""),
    "approver of record accepts several records": (
        "    if len(evidence.approvals) != 1 or evidence.approvals[0].state is not ApprovalState.APPROVED:", "    if not evidence.approvals:"),
}
missed = []
for name, (a, b) in M.items():
    if a not in orig:
        print("N/A", name)
        missed.append(name)
        continue
    t.write_text(orig.replace(a, b, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_post_approval.py", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        t.write_text(orig, encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
