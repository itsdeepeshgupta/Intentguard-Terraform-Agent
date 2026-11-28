import pathlib
import subprocess
import sys

POST = pathlib.Path("intentguard/verifier/post_approval.py")
APPROVAL = pathlib.Path("intentguard/verifier/approval.py")
COLLECT = pathlib.Path("intentguard/collect.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
ADAPTER = pathlib.Path("intentguard/ticket_source/servicenow.py")
orig = {p: p.read_text(encoding="utf-8") for p in (POST, APPROVAL, COLLECT, MOCK, ADAPTER)}

# Only the new variable-tamper tests run, so a CAUGHT here means THOSE tests notice.
TESTS = ["tests/contract/test_verifier_scenarios.py", "-k", "variable_tamper"]

M = [
    ("post_approval ignores VARIABLE events", POST,
     "        if is_after_decision(e, decided_at)\n        and not matches_allowlist(e, approver_user_name)",
     "        if is_after_decision(e, decided_at) and e.kind is not ChangeKind.VARIABLE\n        and not matches_allowlist(e, approver_user_name)"),
    ("the verdict drops VARIABLE events before applying the rule", APPROVAL,
     "evidence.events, decided_at=start,",
     "tuple(e for e in evidence.events if e.kind is not ChangeKind.VARIABLE), decided_at=start,"),
    ("the collector leaves VARIABLE events out of the window", COLLECT,
     "events = tuple(e for e in history if e.at.replace(microsecond=0) >= cut)",
     'events = tuple(e for e in history if e.at.replace(microsecond=0) >= cut and e.kind.value != "variable")'),
    ("the ServiceNow adapter reports no variable events", ADAPTER,
     "        self._variable_events(ritm_id, coarse, add)\n",
     "        pass\n"),
    ("the Mock records no event for a variable change", MOCK,
     '        self._add_event(record, ChangeKind.VARIABLE, "sc_item_option", f"opt-{name}", name, at, by)',
     "        pass"),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", *TESTS, "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        r = None
    finally:
        path.write_text(orig[path], encoding="utf-8")
    caught = r is None or r.returncode != 0
    print(("CAUGHT " if caught else "MISSED ") + name, flush=True)
    if not caught:
        missed.append(name)
print("missed:", missed)
