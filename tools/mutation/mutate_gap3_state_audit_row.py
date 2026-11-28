import pathlib
import subprocess
import sys

BOOTSTRAP = pathlib.Path("servicenow/bootstrap.py")
orig = {BOOTSTRAP: BOOTSTRAP.read_text(encoding="utf-8")}

TESTS = ["tests/unit/test_bootstrap_check.py"]

PREFER = 'if element not in chosen or row.get("name") == "sc_req_item":'
DECIDED = "decided by the sys_dictionary row on table {row.get('name')}"

M = [
    ("the preference order is swapped (the task row wins over sc_req_item)", BOOTSTRAP,
     PREFER, 'if element not in chosen or row.get("name") == "task":'),
    ("there is no preference (the first row listed wins)", BOOTSTRAP,
     PREFER, "if element not in chosen:"),
    ("the last row listed wins", BOOTSTRAP,
     PREFER, "if True:"),
    ("the detail always names sc_req_item", BOOTSTRAP,
     DECIDED, "decided by the sys_dictionary row on table sc_req_item"),
    ("the detail always names task", BOOTSTRAP,
     DECIDED, "decided by the sys_dictionary row on table task"),
    ("the detail leaves the table name out", BOOTSTRAP,
     DECIDED, "decided by the sys_dictionary row"),
    ("a missing entry no longer names the tables looked at", BOOTSTRAP,
     "no sys_dictionary entry for {field_name} on sc_req_item or on task", "no sys_dictionary entry for {field_name}"),
    ("audit OFF is reported as a pass", BOOTSTRAP,
     '        if not _truthy(row.get("audit")):\n            results.append(Check(name, Status.WARN, f"audit is OFF for {field_name}',
     '        if False:\n            results.append(Check(name, Status.WARN, f"audit is OFF for {field_name}'),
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
