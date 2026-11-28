import pathlib
import subprocess
import sys

PA = pathlib.Path("intentguard/verifier/post_approval.py")
LIVE = pathlib.Path("servicenow/live.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
FAKE = pathlib.Path("tests/unit/fake_live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (PA, LIVE, MOCK, FAKE)}

OWNED = '    return event.kind is ChangeKind.FIELD and (event.table, event.field or "") in AGENT_OWNED_FIELDS'
M = [
    ("smoke: an approved record next to a rejected one wins", LIVE, "            if rejected:  # a rejection is a decision", "            if rejected and not decided_times:  # a rejection is a decision"),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_post_approval.py", "tests/unit/test_live.py", "tests/unit/test_mock_tickets.py",
                            "tests/unit/test_servicenow_writes.py", "tests/contract", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        path.write_text(orig[path], encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name, flush=True)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
