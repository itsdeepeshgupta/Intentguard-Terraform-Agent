import pathlib
import subprocess
import sys

t = pathlib.Path("servicenow/live.py")
orig = t.read_text(encoding="utf-8")
M = {
    "published verdict ignores the published list": (
        "        if has(published):\n", "        if has(published) or in_draft:\n"),
    "filters on unconfirmed columns": (
        '            if columns is None or "flow" not in columns:\n                continue\n', "            if columns is None:\n                continue\n"),
    "guard allows PATCH on flow tables": (
        '        if method == "DELETE" and table and table["id"]', '        if method == "PATCH" and table and table["table"].startswith(READ_PREFIXES):\n            return\n        if method == "DELETE" and table and table["id"]'),
    "published snapshot taken from latest_snapshot": (
        'if pointer == "master_snapshot":', 'if pointer == "latest_snapshot":'),
    "execution order ignored": (
        "        return sorted(items), checked", "        return list(reversed(sorted(items))), checked"),
    "unreadable table reported as empty": (
        '            self._unreadable(table)\n            return None\n        fields = [f for f in wanted', '            return []\n        fields = [f for f in wanted'),
    "payload-like columns selected": (
        'EXEC_FIELDS = ("sys_id", "order",', 'EXEC_FIELDS = ("payload", "sys_id", "order",'),
}
missed = []
for name, (a, b) in M.items():
    if a not in orig:
        print("N/A", name)
        missed.append(name)
        continue
    t.write_text(orig.replace(a, b, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_live.py", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        t.write_text(orig, encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
