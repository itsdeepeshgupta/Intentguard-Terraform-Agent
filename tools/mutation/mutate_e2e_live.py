"""Mutation checks for tools/e2e_live_sg_port.py (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_e2e_live.py
Each mutation breaks a rule of the guided run; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

GUARD = '    if any(flag in argv for flag in FORBIDDEN_FLAGS) or any(a.split("=", 1)[0] in FORBIDDEN_FLAGS for a in argv):'

M = [
    ("the argv guard does nothing", [(GUARD, "    if False:")]),
    ("only --apply is forbidden", [('FORBIDDEN_FLAGS = ("--apply", "--bind")', 'FORBIDDEN_FLAGS = ("--apply",)')]),
    ("only --bind is forbidden", [('FORBIDDEN_FLAGS = ("--apply", "--bind")', 'FORBIDDEN_FLAGS = ("--bind",)')]),
    ("the --flag=value form slips through", [(' or any(a.split("=", 1)[0] in FORBIDDEN_FLAGS for a in argv)', "")]),
    ("the live wrapper bypasses the guard", [('return self.d.live_main(safe_argv(["--env-file", self.a.env_file, *argv]))', 'return self.d.live_main(["--env-file", self.a.env_file, *argv])')]),
    ("the cli wrapper bypasses the guard", [("self.d.cli_main(safe_argv([*argv, \"--env-file\", self.a.env_file])", "self.d.cli_main([*argv, \"--env-file\", self.a.env_file]")]),
    ("a stop does not stop", [("        raise Stop\n\n    # ---- the steps ----", "        return\n\n    # ---- the steps ----")]),
    ("a missing intent is not noticed", [("        if Reason.NO_INTENT in reasons:", "        if False:")]),
    ("a missing approval is not noticed", [("        if reasons & {Reason.NO_APPROVAL, Reason.APPROVAL_NOT_APPROVED}:", "        if False:")]),
    ("any ticket with NO_BINDING is sent to the bind step", [("        if reasons == {Reason.NO_BINDING}:", "        if Reason.NO_BINDING in reasons:")]),
    ("other approval reasons are ignored", [("        if reasons:\n            raise Blocked(", "        if False:\n            raise Blocked(")]),
    ("the target is not checked before step 5", [("        if settings.target != LOCALSTACK or not _is_loopback(settings):", "        if False:")]),
    ("the endpoint is not checked before step 5", [("        if settings.target != LOCALSTACK or not _is_loopback(settings):", "        if settings.target != LOCALSTACK:")]),
    ("a failing record-plan is ignored", [('        if code != 0:\n            raise Blocked("record-plan failed")', '        if False:\n            raise Blocked("record-plan failed")')]),
    ("a gate that does not pass is ignored", [('        if code != 0:\n            raise Blocked("the gate did not pass")', '        if False:\n            raise Blocked("the gate did not pass")')]),
    ("the gate gets another commit", [('"gate", "--ticket", t, "--commit", commit,', '"gate", "--ticket", t, "--commit", "0" * 40,')]),
    ("the gate does not require provenance", [('"--provenance", a.provenance, "--require-provenance")  # fmt: skip\n        self.say(f"gate exit code', '"--provenance", a.provenance)  # fmt: skip\n        self.say(f"gate exit code')]),
    ("the note does not require provenance", [('"--require-provenance", "--bindings-db", a.bindings)  # fmt: skip', '"--bindings-db", a.bindings)  # fmt: skip')]),
    ("record-plan reads the mock source", [('"record-plan", "--ticket", t, "--commit", commit, "--source", "servicenow"', '"record-plan", "--ticket", t, "--commit", commit, "--source", "mock"')]),
    ("gate reads the mock source", [('"gate", "--ticket", t, "--commit", commit, "--source", "servicenow"', '"gate", "--ticket", t, "--commit", commit, "--source", "mock"')]),
    ("a folder not made by the script is replaced", [("        if not (root / MARKER_FILE).is_file():", "        if False:")]),
    ("an old folder is not cleared", [("        shutil.rmtree(root)\n", "        pass\n")]),
    ("the scripted agent accepts any target", [('    if settings.target != LOCALSTACK:\n        raise Blocked("the scripted agent only works against LocalStack")', "    if False:\n        raise Blocked('x')")]),
    ("git adds everything", [('["add", "main.tf", ".terraform.lock.hcl", "vars.json"]', '["add", "."]')]),
    ("git uses the machine identity", [('    identity = ["-c", "user.name=intentguard-e2e", "-c", "user.email=e2e@localhost"]', "    identity = []")]),
    ("an odd commit sha is accepted", [("    if sha.returncode != 0 or not _COMMIT.fullmatch(commit):", "    if False:")]),
    ("a git failure is ignored", [("        if done.returncode != 0:", "        if False:")]),
    ("the baseline already has the rule", [('json.dumps({**vars_, "ingress_rules": {}}, sort_keys=True)', "json.dumps(vars_, sort_keys=True)")]),
    ("the agent writes a wider cidr", [('"to_port": item.to_port, "cidr": item.cidr}', '"to_port": item.to_port, "cidr": "0.0.0.0/0"}')]),
    ("the agent writes another port", [('"from_port": item.from_port, "to_port": item.to_port', '"from_port": item.from_port + 1, "to_port": item.to_port')]),
    ("a group name aws refuses is accepted", [('    if item.security_group.startswith("sg-"):', "    if False:")]),
    ("more than one item is accepted", [("    if len(intent.items) != 1 or not isinstance(intent.items[0], SgPortItem):", "    if False:")]),
    ("an unexpected error echoes its message", [('print(f"\\nERROR: {type(problem).__name__}", file=deps.out)', 'print(f"\\nERROR: {type(problem).__name__} {problem}", file=deps.out)')]),
    ("a blocked run exits 0", [('        print(f"\\nBLOCKED: {problem}", file=deps.out)\n        return 1', '        print(f"\\nBLOCKED: {problem}", file=deps.out)\n        return 0')]),
    ("the ticket number is not validated", [("    if args.ticket is not None and not _RITM.fullmatch(args.ticket):", "    if False:")]),
    ("the default server is not web-sg", [('p.add_argument("--server", default="web-sg"', 'p.add_argument("--server", default="sg-web"')]),
    ("the order dry run is not shown first", [('            code = self.live("order-benign", "--server", a.server)', '            code = 0')]),
]

sys.exit(run("tools/e2e_live_sg_port.py", ["tests/unit/test_e2e_live_sg_port.py"], M))
