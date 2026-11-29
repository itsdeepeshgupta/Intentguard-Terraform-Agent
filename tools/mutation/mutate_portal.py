"""Mutation checks for the portal (stages, store, workflow, auth, backend, view, app) and live.reject (2026-11-29).
Run from intentguard/:
    PYTHONPATH=. .venv/bin/python tools/mutation/mutate_portal.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_portal_workflow.py", "tests/unit/test_portal_pipeline.py", "tests/unit/test_portal_app.py", "tests/unit/test_live_demo.py"]
FAST = ["tests/unit/test_portal_workflow.py", "tests/unit/test_portal_pipeline.py", "tests/unit/test_live_demo.py"]

STAGES = [
    ("a GitHub stage is current without source control", [("        elif not current_set and (name not in GITHUB_STAGES or f.scm):", "        elif not current_set:")]),
    ("the merged stage is done before verification", [('        f.pr_state == "merged" and f.applied is True and f.verified is True,', '        f.pr_state == "merged",')]),
    ("the closed stage is done without the ticket closed", [("        f.closed,\n", "        f.verified is True,\n")]),
    ("a failed apply is not shown as blocked", [('"the merged change could not be applied" if f.applied is False else', '"" if f.applied is False else')]),
    ("a failed verification is not shown as blocked", [('else "the created resources did not verify" if f.verified is False else ""', 'else ""')]),
    ("a blocked request is not labelled blocked", [('    if f.proposal_failed or f.approval == "rejected" or f.passed is False or f.applied is False or f.verified is False or f.pr_state == "closed":\n        return "Blocked"', '    if False:\n        return "Blocked"')]),
    ("a closed ticket is not labelled resolved", [('    if f.closed:\n        return "Resolved and closed"\n    if f.pr_state == "merged":\n        return "Verifying', '    if False:\n        return "Resolved and closed"\n    if f.pr_state == "merged":\n        return "Verifying')]),
    ("a merged and applied change is labelled merged only", [('return "Verifying resources" if f.applied is True else "PR merged, applying"', 'return "PR merged, applying"')]),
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
    ("the ticket is not moved to approved", [("                self._move(number, IGState.APPROVED)\n", "                pass\n")]),
    ("a blocked check does not block the ticket", [("            self._move(number, IGState.BLOCKED)\n            if changed:", "            if changed:")]),
    ("a pull request is opened even when the check fails", [("        elif self.scm is not None:\n            self._open_pr(number)", "        if self.scm is not None:\n            self._open_pr(number)")]),
    ("a second pull request is opened", [("        if rec is None or rec.pr_state or rec.tfvars is None:", "        if rec is None or rec.tfvars is None:")]),
    ("the ticket is not moved to pr_open", [("        self._move(number, IGState.PR_OPEN)\n", "")]),
    ("the apply runs without checking the approval again", [("                if not verdict.passed:\n                    self._update(number, passed=False, codes=tuple(verdict.codes), summary=verdict.summary, applied=False)", "                if False:\n                    self._update(number, passed=False, codes=tuple(verdict.codes), summary=verdict.summary, applied=False)")]),
    ("an unmerged pull request is applied", [('            if pr.state == "open":\n                return [StepResult("merge", "waiting"', '            if False:\n                return [StepResult("merge", "waiting"')]),
    ("a pull request closed without a merge is applied", [('            if pr.state == "closed":\n                self._update(number, pr_state="closed")', '            if False:\n                self._update(number, pr_state="closed")')]),
    ("a failed apply does not stop the pipeline", [("                if not outcome.ok:\n                    self._update(number, applied=False)", "                if False:\n                    self._update(number, applied=False)")]),
    ("a failed verification closes the ticket", [("                if not ok:\n                    self._move(number, IGState.BLOCKED)\n                    self._say(number, \"Verification failed", "                if False:\n                    self._move(number, IGState.BLOCKED)\n                    self._say(number, \"Verification failed")]),
    ("the ticket is not moved to closed", [("                self._move(number, IGState.CLOSED)\n", "")]),
    ("the agent writes no work note", [("        self.backend.note(number, text)\n\n    def _move", "        pass\n\n    def _move")]),
    ("the agent's messages are not kept for the portal", [('            self.store.put(replace(rec, activity=rec.activity + (("IntentGuard agent", text),)))', "            pass")]),
    ("a state move the graph forbids is forced", [("        if current != state and can_transition(current, state):", "        if current != state:")]),
    ("a repeated blocked verdict is announced again", [("            if changed:\n                self._say", "            if True:\n                self._say")]),
    ("the automation runs without an approval", [('            if approval_state(evidence) != "approved":', "            if False:")]),
    ("an approval that cannot be recorded is recorded anyway", [('                if reasons != ["NO_BINDING"]:', "                if False:")]),
    ("the plan is rebuilt every time", [("            if rec.plan is None:\n                self.progress(\"the Terraform agent", "            if True:\n                self.progress(\"the Terraform agent")]),
    ("the gate is not run (always PASS)", [("        verdict = self._gate(self.backend.evidence(number), rec.plan)  # fresh", "        verdict = type('V', (), {'passed': True, 'codes': (), 'summary': 'PASS: approval and plan both match'})()  # fresh")]),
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

TRIAGE = [
    ("an unknown catalog item is guessed", [('    if entry is None:\n        return Triage("unknown", "unknown", "unsupported", "", "", known=False)', '    if entry is None:\n        entry = CATALOG["Open Inbound Port"]')]),
    ("broken fields are accepted", [('    except (KeyError, ValueError, TypeError):\n        return Triage(service, kind, request_type, "", "", known=False)', '    except (KeyError, ValueError, TypeError):\n        return Triage(service, kind, request_type, "", "")')]),
]

SCM = [
    ("a second pull request is made for one ticket", [("        if ticket in self._prs:\n            return self._prs[ticket]  # idempotent: one pull request per ticket\n", "")]),
    ("merging closes instead", [('replace(pr, state="merged", merged_by=by)', 'replace(pr, state="closed", merged_by=by)')]),
    ("the description misses the disclaimer", [('"\\n\\nThis pull request was generated by the IntentGuard agent. Review the diff before merging."', '""')]),
]

APPLY = [
    ("a failed apply reports success", [("            return ApplyResult(False, \"apply failed\")", "            return ApplyResult(True, \"apply failed\")")]),
    ("a failed verification reports success", [('[Check("the security group exists", self.verify_ok), Check("the rule is present", self.verify_ok)', '[Check("the security group exists", True), Check("the rule is present", True)')]),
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
code |= run("portal/triage.py", FAST, TRIAGE)
code |= run("portal/scm.py", FAST, SCM)
code |= run("portal/apply.py", FAST, APPLY)
code |= run("portal/store.py", FAST, STORE)
code |= run("portal/workflow.py", T, WORKFLOW)
code |= run("portal/auth.py", T, AUTH)
code |= run("portal/backend.py", T, BACKEND)
code |= run("portal/view.py", T, VIEW)
code |= run("portal/app.py", ["tests/unit/test_portal_app.py"], APP)
code |= run("servicenow/live.py", FAST, LIVE)
sys.exit(code)
