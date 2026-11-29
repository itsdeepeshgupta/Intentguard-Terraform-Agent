"""Mutation checks for the portal (stages, store, workflow, auth, backend, view, app) and live.reject (2026-11-29).
Run from intentguard/:
    PYTHONPATH=. .venv/bin/python tools/mutation/mutate_portal.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_portal_workflow.py", "tests/unit/test_portal_app.py", "tests/unit/test_live_demo.py"]
FAST = ["tests/unit/test_portal_workflow.py", "tests/unit/test_live_demo.py"]

STAGES = [
    ("a GitHub stage can be the current one", [("        elif not current_set and name not in GITHUB_STAGES:", "        elif not current_set:")]),
    ("a rejection is not shown as blocked", [('        2: "the manager rejected it" if f.approval == "rejected" else "",', '        2: "",')]),
    ("a failed check is not shown as blocked", [('        5: "the check blocked the plan" if f.passed is False else "",', '        5: "",')]),
    ("the check stage is done as soon as a plan exists", [("        f.passed is True,\n", "        f.plan,\n")]),
    ("any approval state counts as approved", [('        f.approval == "approved",', "        f.approval is not None,")]),
    ("the recorded stage is always done", [("        f.bound,\n", "        True,\n")]),
    ("a failed intent is not shown as blocked", [('        1: "the model gave no usable intent" if f.proposal_failed else "",', '        1: "",')]),
    ("a rejection is not described in the summary", [('    if f.approval == "rejected":\n        return "Rejected by the manager"', '    if False:\n        return "Rejected by the manager"')]),
    ("a blocked check is described as ready", [('    if f.passed is False:\n        return "Blocked by IntentGuard"', '    if False:\n        return "Blocked by IntentGuard"')]),
]

STORE = [
    ("a failed check is read back as not run", [("None if passed is None else bool(passed), tuple(c for c in codes.split", "bool(passed) or None, tuple(c for c in codes.split")]),
    ("delete does nothing", [('        self._conn.execute("DELETE FROM pipeline WHERE number = ?", (number,))', "        pass")]),
    ("a second write is ignored", [('"INSERT OR REPLACE INTO pipeline', '"INSERT OR IGNORE INTO pipeline')]),
]

WORKFLOW = [
    ("the automation runs without an approval", [('            if approval_state(evidence) != "approved":', "            if False:")]),
    ("an approval that cannot be recorded is recorded anyway", [('                if reasons != ["NO_BINDING"]:', "                if False:")]),
    ("the plan is rebuilt every time", [("            if rec.plan is None:\n                self.progress(\"the Terraform agent", "            if True:\n                self.progress(\"the Terraform agent")]),
    ("the gate is not run (always PASS)", [("        verdict = self._gate(self.backend.evidence(number), rec.plan)", "        verdict = type('V', (), {'passed': True, 'codes': (), 'summary': 'PASS: approval and plan both match'})()")]),
    ("the verdict is written to the ticket every time", [("        if rec.noted_summary != rec.summary:", "        if True:")]),
    ("the verdict is never written to the ticket", [("        if rec.noted_summary != rec.summary:", "        if False:")]),
    ("a rejection continues the pipeline", [("        return [done] + (self.advance(number) if approve else [])", "        return [done] + self.advance(number)")]),
    ("a rejection is sent as an approval", [("            self.backend.decide(number, approve)", "            self.backend.decide(number, True)")]),
    ("the intent is not written to the ticket", [("            self.backend.write_intent(info.number, proposal.intent)", "            pass")]),
    ("the intent always matches the form", [("            matches = canonical_json(proposal.intent) == canonical_json(form_intent(ticket.ref.sys_id, ticket.variables))", "            matches = True")]),
    ("an error message carries the exception text", [('f"{type(problem).__name__}: the step failed (no detail is shown; see the terminal log)"', 'f"{type(problem).__name__}: {problem}"')]),
    ("recheck works without a plan", [("            if rec is None or rec.plan is None:", "            if False:")]),
    ("the request always counts as recorded", [("bound=evidence.binding is not None,", "bound=True,")]),
    ("the plan is not saved before the check", [("                rec = replace(rec, tfvars=tf.tfvars, plan=self._plans.plan_for(tf.tfvars))\n                self.store.put(rec)", "                rec = replace(rec, tfvars=tf.tfvars, plan=self._plans.plan_for(tf.tfvars))")]),
    ("a model with no tfvars does not stop the pipeline", [("                if tf.tfvars is None:\n                    return results + [StepResult(\"plan\", \"error\"", "                if False:\n                    return results + [StepResult(\"plan\", \"error\"")]),
]

AUTH = [
    ("ServiceNow's answer status is ignored", [("    if response.status_code != 200:\n        raise AuthError(\"sign-in failed\")", "    if False:\n        raise AuthError(\"sign-in failed\")")]),
    ("the answer need not name the user", [('    if not any(isinstance(r, dict) and r.get("user_name") == username for r in rows):', "    if False:")]),
    ("employee and manager are swapped", [('roles = {settings.requester_username: "employee", settings.approver_username: "manager", settings.admin_username: "admin"}', 'roles = {settings.requester_username: "manager", settings.approver_username: "employee", settings.admin_username: "admin"}')]),
    ("any ServiceNow account may sign in", [('    if not role or username == "":', "    if False:")]),
    ("the dry password is not checked", [("        if DRY_USERS.get(username) is None or password != DRY_PASSWORD:", "        if DRY_USERS.get(username) is None:")]),  # credential-scan: allow
    ("an empty password is tried", [("    if not isinstance(username, str) or not isinstance(password, str) or not username.strip() or not password:", "    if not isinstance(username, str) or not isinstance(password, str) or not username.strip():")]),  # credential-scan: allow
]

BACKEND = [
    ("the manager sees approvals of other requesters", [("^requested_for={requester['sys_id']}\", \"sys_id,number,short_description\", limit=2)", "\", \"sys_id,number,short_description\", limit=2)")]),
    ("the manager sees approvals that are already decided", [('f"approver={approver[\'sys_id\']}^state=requested"', 'f"approver={approver[\'sys_id\']}"')]),
    ("a rejection is sent as an approval", [("        (self._live.approve(number, False) if approve else self._live.reject(number))", "        self._live.approve(number, False)")]),
]

VIEW = [
    ("the diff lines are not marked as additions", [('"+ " + line for line in', 'line for line in')]),
    ("an unreadable intent counts as matching", [("    except (ValueError, KeyError):\n        return False", "    except (ValueError, KeyError):\n        return True")]),
    ("an unreadable intent is echoed", [('        return ["(no valid intent yet)"]', "        return [intent_text or '']")]),
]

APP = [
    ("results are not kept across a rerun", [('    st.session_state["flash"] = results_ if isinstance(results_, list) else [results_]', "    pass")]),
    ("kept results are never shown", [("    render_flash()\n    {\"employee\"", "    {\"employee\"")]),
    ("a failed sign-in still signs in", [("            except AuthError as problem:\n                st.error(str(problem))\n                return", "            except AuthError as problem:\n                st.session_state.user = type('U', (), {'username': 'x', 'role': 'admin'})()")]),
    ("an employee gets the manager page", [('{"employee": lambda: employee_page(wf, user), "manager": lambda: manager_page(wf, user),', '{"employee": lambda: manager_page(wf, user), "manager": lambda: manager_page(wf, user),')]),
]

LIVE = [
    ("reject sends an approval", [('        self.approve(number, False, decision="rejected")', '        self.approve(number, False, decision="approved")')]),
    ("any decision value is accepted", [('        if decision not in ("approved", "rejected"):', "        if False:")]),
]

code = run("portal/stages.py", FAST, STAGES)
code |= run("portal/store.py", FAST, STORE)
code |= run("portal/workflow.py", T, WORKFLOW)
code |= run("portal/auth.py", T, AUTH)
code |= run("portal/backend.py", T, BACKEND)
code |= run("portal/view.py", T, VIEW)
code |= run("portal/app.py", ["tests/unit/test_portal_app.py"], APP)
code |= run("servicenow/live.py", FAST, LIVE)
sys.exit(code)
