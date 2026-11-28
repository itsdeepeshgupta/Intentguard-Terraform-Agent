"""Mutation checks for `servicenow.live gate-note`, `order-benign --server` and cli.find_provenance (2026-11-28).
Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_live_gate_note.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

TESTS = ["tests/unit/test_live_gate_note.py", "tests/unit/test_live.py", "tests/contract/test_cli.py"]
DRY = '        if not self.apply:\n            self.say("\\nDRY RUN: nothing was written. Add --apply to post the note.")\n            return verdict.passed\n'

LIVE = [
    ("the marker guard is skipped", [("        self.vet_ticket(ticket)  # the [IG-TEST] marker guard, before anything else is read or computed", "        pass")]),
    ("the guard runs after the files are read (a plan error hides it)", [
        ("        self.vet_ticket(ticket)  # the [IG-TEST] marker guard, before anything else is read or computed\n        if not _COMMIT_SHA.fullmatch(commit):", "        if not _COMMIT_SHA.fullmatch(commit):"),
        ("        with ReadOnlyBindingStore(self.bindings_path) as store:\n            evidence = self._evidence(ref, store)\n        record = find_provenance", "        self.vet_ticket(ticket)\n        with ReadOnlyBindingStore(self.bindings_path) as store:\n            evidence = self._evidence(ref, store)\n        record = find_provenance")]),
    ("the note is posted without --apply", [(DRY, "        if False:\n            return verdict.passed\n")]),
    ("the note carries the plan", [("        text = gate_note_text(verdict)\n        self.say(f\"gate verdict", "        text = gate_note_text(verdict) + ' ' + json.dumps(plan)[:200]\n        self.say(f\"gate verdict")]),
    ("the note prefix is dropped", [('    text = f"IntentGuard plan gate: {verdict.summary}"', "    text = verdict.summary")]),
    ("the note is not cut to the limit", [("    return text if len(text) <= NOTE_LIMIT else text[: NOTE_LIMIT - 3] + \"...\"", "    return text")]),
    ("the note limit is huge", [("NOTE_LIMIT = 1000", "NOTE_LIMIT = 10**6")]),
    ("a blocked verdict exits 0 in a dry run", [(DRY, '        if not self.apply:\n            self.say("\\nDRY RUN: nothing was written. Add --apply to post the note.")\n            return True\n')]),
    ("a blocked verdict exits 0 after posting", [("        self.say(\"\\nposted and read back from the journal.\")\n        return verdict.passed", "        self.say(\"\\nposted and read back from the journal.\")\n        return True")]),
    ("require-provenance is not passed to the gate", [("tfvars_bytes=tfvars, require_provenance=require_provenance)", "tfvars_bytes=tfvars, require_provenance=False)")]),
    ("the provenance record is not looked up", [("        record = find_provenance(provenance_path, ref.sys_id, plan) if provenance_path else None", "        record = None")]),
    ("the tfvars are not passed to the gate", [("tfvars_bytes=tfvars, require_provenance=require_provenance)", "tfvars_bytes=None, require_provenance=require_provenance)")]),
    ("the commit is not passed to the gate", [("commit_sha=commit, tfvars_bytes=tfvars, require_provenance=require_provenance)", "commit_sha=None, tfvars_bytes=tfvars, require_provenance=require_provenance)")]),
    ("the commit sha is not validated", [("        if not _COMMIT_SHA.fullmatch(commit):", "        if False:")]),
    ("the binding store is opened writable", [("        with ReadOnlyBindingStore(self.bindings_path) as store:\n            evidence = self._evidence(ref, store)\n        record = find_provenance", "        with BindingStore(self.bindings_path) as store:\n            evidence = self._evidence(ref, store)\n        record = find_provenance")]),
    ("a bad local file is not turned into a refusal", [("        except UsageError as problem:\n            raise Refused(str(problem)) from None\n        with ReadOnlyBindingStore", "        except UsageError:\n            raise\n        with ReadOnlyBindingStore")]),
    ("a provenance store error is not caught", [("    except ProvenanceError as problem:", "    except ZeroDivisionError as problem:")]),
    ("the require flag is not passed from the command line", [("args.provenance, args.require_provenance)", "args.provenance, False)")]),
    ("gate-note is dispatched to the plain note", [("            passed = live.gate_note(args.number, args.plan, args.tfvars, args.commit, args.provenance, args.require_provenance)", "            live.note(args.number)")]),
    ("an invalid server name is accepted", [('                shown["server"] = sanitise(server, "security_group")', '                shown["server"] = server')]),
    ("the chosen server is not ordered", [('        variables = {**shown, "justification": BENIGN_JUSTIFICATION}', '        variables = {**BENIGN_VARIABLES, "justification": BENIGN_JUSTIFICATION}')]),
    ("the server option is not passed on", [("            live.order_benign(args.server)", "            live.order_benign()")]),
    ("the note is written by a work-note body with other fields", [("        self.say(\"\\nposted and read back from the journal.\")\n        return verdict.passed", "        self.tickets.set_state(ref, IGState.BLOCKED)\n        self.say(\"\\nposted and read back from the journal.\")\n        return verdict.passed")]),
]

CLI = [
    ("find_provenance returns only the newest row", [("        record = store.get(ticket_sys_id, digest) if digest else None\n        if record is None:\n            record = store.latest(ticket_sys_id)", "        record = store.latest(ticket_sys_id)")]),
    ("find_provenance has no fallback to the ticket's latest row", [("        if record is None:\n            record = store.latest(ticket_sys_id)\n        return record", "        return record")]),
    ("find_provenance opens the store writable", [("    with ReadOnlyProvenanceStore(path) as store:\n        digest", "    with ProvenanceStore(path) as store:\n        digest")]),
    ("find_provenance ignores the ticket", [("store.get(ticket_sys_id, digest) if digest else None", "store.get('ff' * 16, digest) if digest else None")]),
]

code = run("servicenow/live.py", TESTS, LIVE)
code |= run("intentguard/cli.py", TESTS, CLI)
sys.exit(code)
