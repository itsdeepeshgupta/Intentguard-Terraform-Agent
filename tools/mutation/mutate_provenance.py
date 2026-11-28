"""Mutation checks for provenance.py, provenance_store.py, the gate's provenance extension and cli.py (2026-11-28).
Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_provenance.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

TESTS = [
    "tests/unit/test_provenance.py",
    "tests/unit/test_provenance_store.py",
    "tests/unit/test_gate_provenance.py",
    "tests/unit/test_gate.py",
    "tests/contract/test_cli.py",
    "tests/unit/test_target_isolation.py",
    "tests/unit/test_gate_isolation.py",
]

PROVENANCE = [
    ("the plan hash is not compared", [("    if plan_hash is None or plan_hash != record.plan_sha256:", "    if False:")]),
    ("the intent hash is not compared", [("    if not isinstance(evidence_binding_hash, str) or evidence_binding_hash != record.intent_hash:", "    if False:")]),
    ("nothing bound is accepted", [("    if not isinstance(evidence_binding_hash, str) or evidence_binding_hash != record.intent_hash:", "    if isinstance(evidence_binding_hash, str) and evidence_binding_hash != record.intent_hash:")]),
    ("the commit is not compared", [("    if not isinstance(commit_sha, str) or commit_sha != record.commit_sha:", "    if False:")]),
    ("a missing commit is accepted", [("    if not isinstance(commit_sha, str) or commit_sha != record.commit_sha:", "    if commit_sha is not None and commit_sha != record.commit_sha:")]),
    ("the commit is compared case-insensitively", [("    if not isinstance(commit_sha, str) or commit_sha != record.commit_sha:", "    if not isinstance(commit_sha, str) or commit_sha.lower() != record.commit_sha:")]),
    ("the tfvars are not compared", [("    if tfvars_hash is None or tfvars_hash != record.tfvars_sha256:", "    if False:")]),
    ("missing tfvars are accepted", [("    if tfvars_hash is None or tfvars_hash != record.tfvars_sha256:", "    if tfvars_hash is not None and tfvars_hash != record.tfvars_sha256:")]),
    ("the ticket is not compared", [("    if ticket_sys_id is not None and record.ticket_sys_id != ticket_sys_id:", "    if False:")]),
    ("a malformed record is not reported", [("    if _problem(record):\n        return [PROV_MALFORMED]", "    if False:\n        return [PROV_MALFORMED]")]),
    ("a non-record is not rejected by the validator", [('    if not isinstance(record, ProvenanceRecord):\n        return "not a ProvenanceRecord"', "    if False:\n        return None")]),
    ("the target is not validated", [("    if record.target not in TARGETS:", "    if False:")]),
    ("the commit pattern is loosened", [('_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")', '_COMMIT = re.compile(r"[0-9a-fA-F]{4,64}")')]),
    ("the canonical form is not sorted", [('json.dumps(value, sort_keys=True, separators=(",", ":")', 'json.dumps(value, sort_keys=False, separators=(",", ":")')]),
    ("the plan hash uses the Python repr", [('return sha256_hex(_dumps(plan_json).encode("utf-8"))', 'return sha256_hex(str(plan_json).encode("utf-8"))')]),
    ("NaN is allowed in a hashed plan", [("allow_nan=False", "allow_nan=True")]),
    ("a plan that is not JSON data raises instead of having no hash", [("    except (TypeError, ValueError, RecursionError):", "    except RecursionError:")]),
    ("a field is left out of the record hash", [("{f.name: getattr(record, f.name) for f in fields(record)}", '{f.name: getattr(record, f.name) for f in fields(record) if f.name != "target"}')]),
    ("a non-canonical stored record is accepted", [("    if canonical_record(record) != text:", "    if False:")]),
    ("extra keys in a stored record are accepted", [("    if not isinstance(data, dict) or set(data) != names:", "    if not isinstance(data, dict):")]),
    ("a naive timestamp is accepted", [("    if moment.tzinfo is None or moment.utcoffset() is None:", "    if False:")]),
    ("tfvars text is accepted as bytes", [("isinstance(tfvars_bytes, (bytes, bytearray))", "isinstance(tfvars_bytes, (bytes, bytearray, str))")]),
    ("the module reads a clock", [("import hashlib\n", "import hashlib\nimport time\n")]),
]

GATE = [
    ("a required record is not required", [("    elif require_provenance:\n        gate_codes.append(GATE_NO_PROVENANCE)", "    elif False:\n        gate_codes.append(GATE_NO_PROVENANCE)")]),
    ("provenance codes do not block", [("and not prov_codes and not gate_codes", "and not gate_codes")]),
    ("a falsy record is treated as none", [("    if provenance is not None:\n        try:", "    if provenance:\n        try:")]),
    ("with nothing bound the record's own hash is used", [("evidence.binding.bound_hash if evidence.binding is not None else None", 'evidence.binding.bound_hash if evidence.binding is not None else getattr(provenance, "intent_hash", None)')]),
    ("the ticket is not passed to the check", [("commit_sha, tfvars_bytes, evidence.ticket.sys_id))", "commit_sha, tfvars_bytes))")]),
    ("the record's own commit is used", [("plan_json, commit_sha, tfvars_bytes, evidence.ticket.sys_id", 'plan_json, getattr(provenance, "commit_sha", None), tfvars_bytes, evidence.ticket.sys_id')]),
    ("the record's own tfvars hash is trusted", [("plan_json, commit_sha, tfvars_bytes, evidence.ticket.sys_id", "plan_json, commit_sha, b'', evidence.ticket.sys_id")]),
    ("the provenance part is left out of the summary", [('        parts.append("provenance=" + ",".join(prov_codes))', "        pass")]),
    ("an exception in the provenance check is swallowed", [("        except Exception:\n            gate_codes.append(GATE_ERROR)\n    elif require_provenance:", "        except Exception:\n            pass\n    elif require_provenance:")]),
    ("provenance codes are left out of the codes", [("            + list(prov_codes)\n", "")]),
    ("the gate imports the provenance store", [("import re\n", "import re\nfrom intentguard import provenance_store\n")]),
]

CLI = [
    ("a blocked verdict exits 0", [("    return EXIT_PASS if verdict.passed else EXIT_BLOCKED", "    return EXIT_PASS")]),
    ("a blocked verdict exits 2", [("    return EXIT_PASS if verdict.passed else EXIT_BLOCKED", "    return EXIT_PASS if verdict.passed else EXIT_ERROR")]),
    ("an internal error exits 0", [('        print(f"ERROR: {type(problem).__name__}", file=err)\n        return EXIT_ERROR', '        print(f"ERROR: {type(problem).__name__}", file=err)\n        return EXIT_PASS')]),
    ("a usage error exits 0", [('        print(f"ERROR: {problem}", file=err)\n        return EXIT_ERROR', '        print(f"ERROR: {problem}", file=err)\n        return EXIT_PASS')]),
    ("a usage error exits 1", [('        print(f"ERROR: {problem}", file=err)\n        return EXIT_ERROR', '        print(f"ERROR: {problem}", file=err)\n        return EXIT_BLOCKED')]),
    ("any SystemExit is a pass", [("        return EXIT_PASS if stop.code in (0, None) else EXIT_ERROR", "        return EXIT_PASS")]),
    ("an odd return value is passed through", [("    return code if isinstance(code, int) and not isinstance(code, bool) and code in (EXIT_PASS, EXIT_BLOCKED) else EXIT_ERROR", "    return code")]),
    ("only Exception is caught (an interrupt escapes)", [("    except BaseException as problem:", "    except Exception as problem:")]),
    ("the commit is not validated", [("    if not _COMMIT.fullmatch(args.commit):", "    if False:")]),
    ("the ticket number is not validated", [("    if not _RITM.fullmatch(args.ticket):", "    if False:")]),
    ("the binding store is opened writable", [("with ReadOnlyBindingStore(args.bindings) as store:", 'with __import__("intentguard.verifier.bindings", fromlist=["x"]).BindingStore(args.bindings) as store:')]),
    ("the provenance store is opened writable", [("with ReadOnlyProvenanceStore(args.provenance) as store:", "with ProvenanceStore(args.provenance) as store:")]),
    ("the row for the presented plan is not looked up", [("            record = store.get(ref.sys_id, digest) if digest else None", "            record = None")]),
    ("there is no fallback to the recorded plan of the ticket", [("                record = store.latest(ref.sys_id)", "                pass")]),
    ("only the newest row is used", [("            record = store.get(ref.sys_id, digest) if digest else None", "            record = store.latest(ref.sys_id)")]),
    ("require-provenance is not passed on", [("require_provenance=args.require_provenance", "require_provenance=False")]),
    ("the tfvars bytes are not passed on", [("tfvars_bytes=tfvars, require_provenance", "tfvars_bytes=None, require_provenance")]),
    ("the commit is not passed on", [("provenance=record, commit_sha=args.commit,", "provenance=record, commit_sha=None,")]),
    ("record-plan accepts a non-LocalStack target", [("    if settings.target != LOCALSTACK:", "    if False:")]),
    ("record-plan accepts an unbound ticket", [("    if evidence.binding is None:", "    if False:")]),
    ("re-recording the same plan is an error", [("        if existing is not None and replace(existing, created_at=record.created_at) == record:", "        if False:")]),
    ("any existing row counts as the same record", [("        if existing is not None and replace(existing, created_at=record.created_at) == record:", "        if existing is not None:")]),
    ("created_at is read from the real clock", [("created_at=deps.clock(),", "created_at=datetime.now(timezone.utc),")]),
    ("the plan file is not written on request", [("    if args.plan_out:", "    if False:")]),
    ("the var file is looked up relative to the working directory", [("var_file if var_file.is_absolute() else workdir / var_file", "var_file")]),
    ("the intent hash recorded is not the bound one", [("intent_hash=evidence.binding.bound_hash,", 'intent_hash="ab" * 32,')]),
    ("a ticket write method is called", [("    print(f\"{ref.number}: {verdict.summary}\", file=deps.out)", "    source = deps.source_factory(args)\n    source.add_work_note(ref, 'x')\n    print(f\"{ref.number}: {verdict.summary}\", file=deps.out)")]),
    ("the output carries the plan path and values", [("    print(f\"{ref.number}: {verdict.summary}\", file=deps.out)", "    print(f\"{ref.number}: {verdict.summary} {json.dumps(plan)[:400]}\", file=deps.out)")]),
    ("the error message echoes the exception text", [('print(f"ERROR: {type(problem).__name__}", file=err)', 'print(f"ERROR: {type(problem).__name__} {problem}", file=err)')]),
]

STORE = [
    ("the no-update trigger is missing", [('    "provenance_no_update": """CREATE TRIGGER provenance_no_update BEFORE UPDATE ON provenance\n        BEGIN SELECT RAISE(ABORT, \'provenance rows are immutable: UPDATE refused\'); END""",\n', "")]),
    ("the no-delete trigger is missing", [('    "provenance_no_delete": """CREATE TRIGGER provenance_no_delete BEFORE DELETE ON provenance\n        BEGIN SELECT RAISE(ABORT, \'provenance rows are immutable: DELETE refused\'); END""",\n', "")]),
    ("the no-replace trigger is missing", [("WHEN EXISTS (SELECT 1 FROM provenance WHERE ticket_sys_id = NEW.ticket_sys_id AND plan_sha256 = NEW.plan_sha256)", "WHEN 0")]),
    ("the schema check does not raise", [("        if set(rows) != set(_SCHEMA) or any(_normal(rows[n] or \"\") != _normal(_SCHEMA[n]) for n in _SCHEMA):", "        if False:")]),
    ("the schema check ignores the SQL text", [(" or any(_normal(rows[n] or \"\") != _normal(_SCHEMA[n]) for n in _SCHEMA):", ":")]),
    ("a row that disagrees with its record is accepted", [("        if (record.ticket_sys_id, record.plan_sha256, record.created_at) != (ticket, plan, created) or record_hash(record) != digest:", "        if False:")]),
    ("only the record hash is checked, not the columns", [("(record.ticket_sys_id, record.plan_sha256, record.created_at) != (ticket, plan, created) or record_hash(record) != digest", "record_hash(record) != digest")]),
    ("a conflicting record is silently kept", [('            raise ProvenanceConflict("a different record already exists for this ticket and plan")', "            return existing")]),
    ("latest returns the oldest", [("ORDER BY created_at DESC, rowid DESC LIMIT 1", "ORDER BY created_at ASC, rowid ASC LIMIT 1")]),
    ("latest ignores the ticket", [("            \"WHERE ticket_sys_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1\", (ticket_sys_id,)).fetchone()", "            \"WHERE ? ORDER BY created_at DESC, rowid DESC LIMIT 1\", (ticket_sys_id,)).fetchone()")]),
    ("the read-only reader opens read-write", [("?mode=ro", "?mode=rw")]),
    ("a non-record can be stored", [("        if not isinstance(record, ProvenanceRecord):\n            raise TypeError(\"a ProvenanceRecord is required\")\n", "")]),
]

code = run("intentguard/provenance.py", TESTS, PROVENANCE)
code |= run("intentguard/gate.py", TESTS, GATE)
code |= run("intentguard/cli.py", TESTS, CLI)
code |= run("intentguard/provenance_store.py", TESTS, STORE)
sys.exit(code)
