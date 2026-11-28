import pathlib
import subprocess
import sys

t = pathlib.Path("servicenow/live.py")
orig = t.read_text(encoding="utf-8")
M = {
    "no polling": ("        while not current and waited < GROUP_POLL_SECONDS:", "        while False:"),
    "waits even when the group is set": ("        while not current and waited < GROUP_POLL_SECONDS:", "        while waited < GROUP_POLL_SECONDS:"),
    "polls for 60 s": ("GROUP_POLL_SECONDS = 15", "GROUP_POLL_SECONDS = 60"),
    "created-by not shown": ("by {made.get('sys_created_by') or '(unknown)'}", "by (unknown)"),
}
missed = []
for name, (a, b) in M.items():
    assert a in orig, name
    t.write_text(orig.replace(a, b, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_live.py", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        t.write_text(orig, encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
