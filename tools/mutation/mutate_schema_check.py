import pathlib
import subprocess
import sys

# The shared schema check of the binding store (_Reader._check_schema and its callers). Written 2026-11-28 because the
# older mutate_5a.py "the schema is not checked" mutation went stale when the check moved into the shared base class.
BINDINGS = pathlib.Path("intentguard/verifier/bindings.py")
orig = {BINDINGS: BINDINGS.read_text(encoding="utf-8")}

TESTS = ["tests/unit/test_binding_store.py", "tests/unit/test_live.py::test_a_tampered_binding_store_is_an_error_not_a_verdict",
         "tests/contract/test_verifier_scenarios.py"]

BIND_CHECK = "        stamp = _format(now)\n        self._check_schema()\n"
GET_CHECK = "        self._check_schema()\n        row = self._conn.execute("
RO_CHECK = '?mode=ro", uri=True, isolation_level=None)\n        self._check_schema()'
SET_TEST = "if set(rows) != set(_SCHEMA) or any("
ANY_FOR = "for n in _SCHEMA)"

# Each mutation is (name, [(old, new), ...]); the pairs are applied together. A pair list is needed where the check is
# repeated (bind() and get() both run it), so one edit alone would be masked by the other.
M = [
    ("bind() skips its own check (get() still checks before the insert)", [
        (BIND_CHECK, "        stamp = _format(now)\n")]),
    ("bind() and get() both skip the check (a tampered store is written to)", [
        (BIND_CHECK, "        stamp = _format(now)\n"),
        (GET_CHECK, "        row = self._conn.execute(")]),
    ("get() skips the check (open and bind still check)", [
        (GET_CHECK, "        row = self._conn.execute(")]),
    ("the read-only reader skips the check when it opens (get() still checks)", [
        (RO_CHECK, '?mode=ro", uri=True, isolation_level=None)')]),
    ("the read-only reader never checks (open and get both skip)", [
        (RO_CHECK, '?mode=ro", uri=True, isolation_level=None)'),
        (GET_CHECK, "        row = self._conn.execute(")]),
    ("weakened: a dropped trigger is not noticed (extra names fail, missing names pass)", [
        (SET_TEST, "if not set(rows) <= set(_SCHEMA) or any("),
        (ANY_FOR, "for n in rows)")]),
    ("weakened: only the set of names is compared, not the SQL (a do-nothing trigger passes)", [
        (" or any(_normal(rows[n] or \"\") != _normal(_SCHEMA[n]) for n in _SCHEMA):", ":")]),
    ("weakened: only the table SQL is compared, not the trigger SQL", [
        (ANY_FOR, 'for n in ("bindings",))')]),
    ("the mismatch is detected but not raised", [
        ('            raise BindingStoreTampered("the binding table or one of its triggers is not what this module created")',
         "            return")]),
    ("the check is skipped whenever the table is present (only a missing table is noticed)", [
        ("        if set(rows) != set(_SCHEMA) or any(", "        if \"bindings\" not in rows and any(")]),
]

missed = []
for name, pairs in M:
    text = orig[BINDINGS]
    if any(old not in text for old, _ in pairs):
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    for old, new in pairs:
        text = text.replace(old, new, 1)
    BINDINGS.write_text(text, encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", *TESTS, "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        r = None
    finally:
        BINDINGS.write_text(orig[BINDINGS], encoding="utf-8")
    caught = r is None or r.returncode != 0
    print(("CAUGHT " if caught else "MISSED ") + name, flush=True)
    if not caught:
        missed.append(name)
print("missed:", missed)
