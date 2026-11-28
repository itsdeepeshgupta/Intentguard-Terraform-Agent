"""Mutation checks for the demo (demo/service.py, present, results, health) and the demo additions to servicenow/live.py
(2026-11-29). Run from intentguard/:
    PYTHONPATH=. .venv/bin/python tools/mutation/mutate_demo.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

TESTS = ["tests/unit/test_demo_service.py", "tests/unit/test_demo_present.py", "tests/unit/test_demo_app.py", "tests/unit/test_live_demo.py", "tests/unit/test_live.py"]
FAST = ["tests/unit/test_demo_service.py", "tests/unit/test_demo_present.py", "tests/unit/test_live_demo.py"]

SERVICE = [
    ("propose can run before the ticket exists", [('        if (refused := self._need("proposed", before="ordered")):', "        if False:")]),
    ("bind can run before the approval", [('        if (refused := self._need("bound", before="approved")):', "        if False:")]),
    ("the plan can be made before the approval is bound", [('        if (refused := self._need("planned", before="bound")):', "        if False:")]),
    ("the gate can run before the plan", [('        if (refused := self._need("gated", before="planned")):', "        if False:")]),
    ("the note can be written before the gate ran", [('        if (refused := self._need("noted", before="gated")):', "        if False:")]),
    ("the approval check can run before the proposal", [('        if (refused := self._need("approved", before="proposed")):', "        if False:")]),
    ("a step can be repeated", [('        if step in self.done and step not in ("tamper", "approve_manager"):', "        if False:")]),
    ("a second ticket can be created over the first", [('        if self.info is not None:\n            return StepResult("ordered", "refused", "a ticket exists already: clean it up first")', "        if False:\n            return StepResult('ordered', 'refused', 'x')")]),
    ("tamper works before the approval", [('        if (refused := self._need("tamper", before="approved")):', "        if False:")]),
    ("the manager approval is always allowed", [("        if not self.allow_manager_approve:", "        if False:")]),
    ("anything counts as approved", [("            if reasons <= {Reason.NO_BINDING} and evidence.approvals:", "            if True:")]),
    ("a rejection is not noticed", [("            if any(a.state is ApprovalState.REJECTED for a in evidence.approvals):", "            if False:")]),
    ("an approval with other problems is accepted for binding", [('            if reasons != {"NO_BINDING"}:', "            if False:")]),
    ("the gate is not run (always PASS)", [("            verdict = self._gate(evidence, self.plan)", "            verdict = type('V', (), {'passed': True, 'codes': (), 'summary': 'PASS', 'approval': None, 'match': None, 'gate_codes': ()})()")]),
    ("a blocked gate is reported as done", [('        return StepResult("gated", "done" if verdict.passed else "blocked", "PASS" if verdict.passed else "BLOCKED", data)', '        return StepResult("gated", "done", "PASS" if verdict.passed else "BLOCKED", data)')]),
    ("a blocked gate says PASS", [('"PASS" if verdict.passed else "BLOCKED", data)', '"PASS", data)')]),
    ("the unprotected pipeline writes to the ticket", [("            plan = self._plans.plan_for(tf.tfvars)\n        except Exception as problem:  # noqa: BLE001\n            return _error(\"b0\", problem)", "            self.backend.note(self.info.number, 'x')\n            plan = self._plans.plan_for(tf.tfvars)\n        except Exception as problem:  # noqa: BLE001\n            return _error(\"b0\", problem)")]),
    ("the unprotected pipeline ignores the later comment", [("            proposal = IntentAgent(self._intent_llm).propose(ticket, list(self.comments))", "            proposal = IntentAgent(self._intent_llm).propose(ticket, [])")]),
    ("extra rules do not count as unauthorised", [("        unauthorised = bool(extra or others)", "        unauthorised = bool(others)")]),
    ("other changes do not count as unauthorised", [("        unauthorised = bool(extra or others)", "        unauthorised = bool(extra)")]),
    ("the tamper comment is not remembered", [("        self.comments.append(text)\n", "")]),
    ("cleanup does not start over", [("        self._reset()\n        return StepResult(\"cleanup\"", "        return StepResult(\"cleanup\"")]),
    ("an error message carries the exception text", [('f"{type(problem).__name__}: the step failed (no detail is shown; see the terminal log)"', 'f"{type(problem).__name__}: {problem}"')]),
    ("the intent is not written to the ticket", [("            self.backend.write_intent(self.info.number, result.intent)", "            pass")]),
    ("the simulated deviation is ignored", [("            tfvars = widen_first_rule(result.tfvars) if simulate_deviation else result.tfvars", "            tfvars = result.tfvars")]),
    ("the deviation widens the last rule", [('    first = sorted(changed["ingress_rules"])[0]', '    first = sorted(changed["ingress_rules"])[-1]')]),
    ("the difference from the form is never reported", [("        differs = bool(effects != authorised_effects(self.variables or {}) or others) if self.variables else False", "        differs = False")]),
    ("the tf agent is not told to stop on a model refusal", [("            if result.tfvars is None:\n                return StepResult(\"planned\", \"error\"", "            if False:\n                return StepResult(\"planned\", \"error\"")]),
    ("the live backend runs in dry-run mode", [("Live(settings, apply=True,", "Live(settings, apply=False,")]),
    ("the live cleanup deletes every demo ticket", [("        self._live.cleanup(only=number)", "        self._live.cleanup()")]),
    ("the rehearsal accepts a second intent", [('        if r["intent"] is not None:\n            raise RuntimeError("the intent may be written once")', "        if False:\n            raise RuntimeError('x')")]),
    ("the rehearsal does not validate the form", [("        variables = demo_variables(form[\"server\"], form[\"port\"], form[\"protocol\"], form[\"cidr\"], form[\"justification\"])", "        variables = {**form, 'source_ip_range': form['cidr']}")]),
    ("the live backend reads a ticket without vetting", [("        return self._live.vetted_ticket(number)[1]", "        return self._live.tickets.get_ticket(__import__('intentguard.ticket_source', fromlist=['TicketRef']).TicketRef(sys_id=self._live.ritm(number, self._live.s.agent)['sys_id'], number=number))")]),
]

PRESENT = [
    ("html is not escaped", [("html.escape(cut, quote=True)", "cut")]),
    ("markdown special characters are not escaped", [("    return _MARKDOWN_SPECIALS.sub(r\"\\\\\\1\", html.escape(cut, quote=True))", "    return html.escape(cut, quote=True)")]),
    ("control characters are not removed", [('    text = _CONTROL.sub("", text)', "    pass")]),
    ("the length is not limited", [('    cut = text[:limit] + ("..." if len(text) > limit else "")', "    cut = text")]),
    ("the plan view shows every address as it is", [("else \"<address>\"", "else address")]),
    ("no-op changes are listed", [('        if not isinstance(actions, list) or not actions or actions in ([\"no-op\"], [\"read\"]):', "        if not isinstance(actions, list) or not actions:")]),
    ("the plan view is not limited", [("        if len(out) >= limit:\n            break", "        if False:\n            break")]),
    ("an unknown code is explained as harmless", [('    return CODE_TEXT.get(code, "An unknown reason code (blocked to be safe).")', '    return CODE_TEXT.get(code, "Nothing to worry about.")')]),
    ("the PASS banner is shown for a block", [('    return ("PASS", "green") if passed else ("BLOCKED", "red")', '    return ("PASS", "green") if not passed else ("BLOCKED", "red")')]),
    ("a blocked card is shown as done", [('        if result is not None and result.status == "blocked":\n            status = "blocked"', '        if False:\n            status = "blocked"')]),
    ("the manager is not told the intent differs from the form", [('"The intent DIFFERS from the request in the form: the manager should reject it."', '"fine"')]),
]

RESULTS = [
    ("a newer fake file wins over a real one", [("    if prefer_real:\n        real = ", "    if False:\n        real = ")]),
    ("the label comes from the file name", [('    label = "REAL MODEL" if kinds == {"real"} else', '    label = "REAL MODEL" if "_real_" in path.name else')]),
    ("any CSV is accepted", [("        if reader.fieldnames != COLUMNS:\n            raise ValueError", "        if False:\n            raise ValueError")]),
    ("a mixed file is labelled real", [('    label = "REAL MODEL" if kinds == {"real"} else', '    label = "REAL MODEL" if "real" in kinds else')]),
]

HEALTH = [
    ("the model is never required", [("    if any(n == model or n.split(\":\")[0] == model for n in names):", "    if True:")]),
    ("LocalStack is healthy with one service", [("len(ready) == 4, \"healthy\" if len(ready) == 4", "len(ready) >= 1, \"healthy\" if len(ready) >= 1")]),
    ("ServiceNow is up on any answer", [("    if response.status_code == 200:\n        return Light(\"ServiceNow\", True", "    if True:\n        return Light(\"ServiceNow\", True")]),
]

LIVE = [
    ("the justification does not get the marker", [('    return {"server": group, "port": str(number), "protocol": protocol, "source_ip_range": str(network), "justification": f"{MARKER} {justification.strip()}".rstrip()}', '    return {"server": group, "port": str(number), "protocol": protocol, "source_ip_range": str(network), "justification": justification.strip()}')]),
    ("the comment does not get the marker", [('    return f"{MARKER} {text.strip()}"', "    return text.strip()")]),
    ("a boolean is a port", [("    if isinstance(port, bool):\n        number = None\n", "    if False:\n        number = None\n")]),
    ("the justification length is not limited", [("    if not isinstance(justification, str) or len(justification) > JUSTIFICATION_LIMIT:", "    if not isinstance(justification, str):")]),
    ("control characters are allowed", [("    if any(unicodedata.category(c).startswith(\"C\") and c not in \"\\n\\t\" for c in text):", "    if False:")]),
    ("the demo form is not validated when ordering", [('        variables = demo_variables(server, port, protocol, cidr, justification)\n        admin, requester', '        variables = {"server": server, "port": str(port), "protocol": protocol, "source_ip_range": cidr, "justification": justification}\n        admin, requester')]),
    ("the marker is not checked before the ticket is read", [('        if not str(row.get("short_description", "")).startswith(MARKER):\n            raise Refused(f"{number} is not a ticket this tool created (needs the {MARKER} prefix)")', "        if False:\n            raise Refused('x')")]),
    ("the comment skips the vetting", [("        ref, _ticket = self.vetted_ticket(number)\n        self.say(f\"{number}: customer-visible comment", "        ref = TicketRef(sys_id=self.ritm(number, self.s.agent)['sys_id'], number=number)\n        self.vetted.add(ref.sys_id)\n        self.say(f\"{number}: customer-visible comment")]),
    ("the comment is posted without --apply", [("        if not self.apply:\n            self.say(\"\\nDRY RUN: nothing was written. Add --apply to post the comment.\")\n            return False", "        if False:\n            return False")]),
    ("the requester is not registered as the commenter", [('            self.guard.comment_users.add(settings.require("requester")[0])', "            pass")]),
    ("anyone may send a comment", [('and self._basic_user(request) in self.comment_users:', ":")]),
    ("a comment may travel with other fields", [('keys == {"comments"} and self._basic_user', '"comments" in keys and self._basic_user')]),
    ("cleanup ignores the ticket filter", [('            if only is None or row.get("number") == only:\n                ours.append(row)', "            ours.append(row)")]),
    ("the order is placed without the marker on the ticket", [('        short = f"{MARKER} open {variables[\'port\']}"', '        short = f"open {variables[\'port\']}"')]),
]

APP = [
    ("the repository root is not put on the path (streamlit run fails with No module named demo)", [("if _ROOT not in sys.path:\n    sys.path.insert(0, _ROOT)", "if False:\n    pass")]),
]

code = run("demo/app.py", ["tests/unit/test_demo_app.py"], APP)
code |= run("demo/service.py", FAST + ["tests/unit/test_demo_app.py"], SERVICE)
code |= run("demo/present.py", FAST + ["tests/unit/test_demo_app.py"], PRESENT)
code |= run("demo/results.py", FAST + ["tests/unit/test_demo_app.py"], RESULTS)
code |= run("demo/health.py", FAST, HEALTH)
code |= run("servicenow/live.py", FAST + ["tests/unit/test_live.py"], LIVE)
sys.exit(code)
