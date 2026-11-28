import pathlib
import subprocess
import sys

BINDINGS = pathlib.Path("intentguard/verifier/bindings.py")
APPROVAL = pathlib.Path("intentguard/verifier/approval.py")
LIVE = pathlib.Path("servicenow/live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (BINDINGS, APPROVAL, LIVE)}

# Only the two new tests run, so a CAUGHT here means THOSE tests notice.
TESTS = ["tests/unit/test_live.py", "-k", "bind_on_a_rejected_ticket or rejected_ticket_stays_unbindable"]

M = [
    ("bind() skips the APPROVAL_NOT_APPROVED reason", BINDINGS,
     "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH}",
     "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH, Reason.APPROVAL_NOT_APPROVED}"),
    ("the verdict no longer reports APPROVAL_NOT_APPROVED", APPROVAL,
     "        if record.state is not ApprovalState.APPROVED:\n            reasons.add(Reason.APPROVAL_NOT_APPROVED)",
     "        if False:\n            reasons.add(Reason.APPROVAL_NOT_APPROVED)"),
    ("verify --bind treats a refused bind as success (exit 0)", LIVE,
     "            except BindingRefused as problem:\n                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return False",
     "            except BindingRefused as problem:\n                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return True"),
    ("verify --bind does not print the reasons of a refusal", LIVE,
     "                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return False",
     "                self.say(\"\\nnot bound\")\n                return False"),
    ("verify --bind prints a success message after a refusal", LIVE,
     "                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return False",
     "                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                self.say(f\"\\nbound in {self.bindings_path}\")\n                return False"),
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
