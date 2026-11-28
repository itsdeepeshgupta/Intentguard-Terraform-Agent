import pathlib
import subprocess
import sys

APPROVAL = pathlib.Path("intentguard/verifier/approval.py")
BINDINGS = pathlib.Path("intentguard/verifier/bindings.py")
COLLECT = pathlib.Path("intentguard/collect.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
ADAPTER = pathlib.Path("intentguard/ticket_source/servicenow.py")
LIVE = pathlib.Path("servicenow/live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (APPROVAL, BINDINGS, COLLECT, MOCK, ADAPTER, LIVE)}

VERDICT = ["tests/unit/test_approval_verdict.py", "tests/unit/test_binding_store.py", "tests/contract/test_verifier_scenarios.py"]
SOURCES = ["tests/contract/test_ticket_source_contract.py", "tests/unit/test_mock_tickets.py", "tests/unit/test_servicenow_writes.py"]
LIVE_TESTS = ["tests/unit/test_live.py"]

WRITES = '''    writes = [e for e in evidence.history
              if e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]  # fmt: skip'''

M = [
    ("live propose: the early check of the approvals is gone", LIVE, "        if self._read(lambda: self.tickets.get_approval(ref)).approvals:\n            raise Refused(", "        if False:\n            raise Refused(", LIVE_TESTS),
]

missed = []
for name, path, old, new, tests in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", *tests, "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        r = None
    finally:
        path.write_text(orig[path], encoding="utf-8")
    caught = r is None or r.returncode != 0
    print(("CAUGHT " if caught else "MISSED ") + name, flush=True)
    if not caught:
        missed.append(name)
print("missed:", missed)
