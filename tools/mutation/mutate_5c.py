import pathlib
import subprocess
import sys

LIVE = pathlib.Path("servicenow/live.py")
BIND = pathlib.Path("intentguard/verifier/bindings.py")
orig = {p: p.read_text(encoding="utf-8") for p in (LIVE, BIND)}
TESTS = ["tests/unit/test_live.py", "tests/unit/test_binding_store.py"]

VET_FIRST = '''        if bind:  # the ownership check comes first: an unvetted ticket never gets as far as the store
            self.vet_ticket(self._read(lambda: self.tickets.get_ticket(ref)))
        store = BindingStore(self.bindings_path) if bind else ReadOnlyBindingStore(self.bindings_path)
        with store:'''

M = [
    ("a plain verify opens the writable store (creates the file)", LIVE, "store = BindingStore(self.bindings_path) if bind else ReadOnlyBindingStore(self.bindings_path)", "store = BindingStore(self.bindings_path)"),
    ("--bind does not vet the ticket", LIVE, "            self.vet_ticket(self._read(lambda: self.tickets.get_ticket(ref)))\n        store = BindingStore", "            pass\n        store = BindingStore"),
    ("the store is opened before the ticket is vetted", LIVE, VET_FIRST, '''        store = BindingStore(self.bindings_path) if bind else ReadOnlyBindingStore(self.bindings_path)
        if bind:
            self.vet_ticket(self._read(lambda: self.tickets.get_ticket(ref)))
        with store:'''),
    ("the clock is read inside the library call, not at the boundary", LIVE, "bound = store.bind(evidence, _utcnow())", "bound = store.bind(evidence, datetime.now(timezone.utc))"),
    ("a plain verify always exits 0", LIVE, "            if not bind:\n                return verdict.passed", "            if not bind:\n                return True"),
    ("main always exits 0", LIVE, "    return 0 if passed else 1", "    return 0"),
    ("the verdict is not repeated after binding", LIVE, "            after = self._evidence(ref, store)\n            final = verify_approval(after)\n            self._print_verdict(after, final, \"after binding\")\n            return final.passed", "            return True"),
    ("the verdict always says PASS", LIVE, "{'PASS' if verdict.passed else 'FAIL'}", "{'PASS'}"),
    ("the reason codes are not printed", LIVE, "        for reason in verdict.reasons:\n            self.say(f\"  {reason.value}\")\n", ""),
    ("the intent body is printed", LIVE, "        self.say(f\"current intent hash: {self._current_hash(evidence)}\")", "        self.say(f\"current intent hash: {self._current_hash(evidence)} {evidence.intent_text}\")"),
    ("the current hash is taken from the binding, not recomputed", LIVE, "            return intent_hash(parse_intent_json(text))\n        except Exception:  # noqa: BLE001 - what does not parse", "            return evidence.binding.bound_hash if evidence.binding else intent_hash(parse_intent_json(text))\n        except Exception:  # noqa: BLE001 - what does not parse"),
    ("a refused bind exits 0", LIVE, "                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return False", "                self.say(f\"\\nnot bound: {', '.join(r.value for r in problem.reasons)}\")\n                return True"),
    ("a bind conflict exits 0", LIVE, "                self.say(f\"\\nnot bound: {problem}\")\n                return False", "                self.say(f\"\\nnot bound: {problem}\")\n                return True"),
    ("the agent name given to the evidence is empty", LIVE, "agent_user_name=self.s.ticket.username))\n\n    @staticmethod\n    def _current_hash", "agent_user_name=\"\"))\n\n    @staticmethod\n    def _current_hash"),
    ("a store error is not reported", LIVE, "    except BindingError as problem:\n        print(f\"ERROR: the binding store: {problem}\", file=sys.stderr)\n        return 1", "    except BindingError:\n        return 0"),
    ("the read-only store opens the file read-write", BIND, "?mode=ro", "?mode=rw"),
    ("the read-only store creates a missing database", BIND, "        if not path.is_file():\n            self._conn = None\n            return", "        if not path.is_file():\n            self._conn = sqlite3.connect(path, isolation_level=None)\n            return"),
    ("the read-only store does not check the schema", BIND, "        self._conn = sqlite3.connect(f\"{path.resolve().as_uri()}?mode=ro\", uri=True, isolation_level=None)\n        self._check_schema()", "        self._conn = sqlite3.connect(f\"{path.resolve().as_uri()}?mode=ro\", uri=True, isolation_level=None)"),
    ("the read-only store does not validate the id without a file", BIND, "        if self._conn is None:  # no database file: nothing was ever bound\n            return None", "        if self._conn is None:\n            return None"),
]
# the last mutation keeps the check above it; make it real by removing the id check for the no-file case
M[-1] = ("get skips the id check", BIND, "        if not isinstance(ticket_sys_id, str) or not _SYS_ID.fullmatch(ticket_sys_id):\n            raise ValueError(\"ticket_sys_id must be 32 lowercase hex characters\")\n        if self._conn is None:", "        if self._conn is None:")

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
