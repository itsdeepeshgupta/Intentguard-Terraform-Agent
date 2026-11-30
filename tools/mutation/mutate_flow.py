"""Mutation checks for the live EC2 rule-add flow (2026-11-30): the request writer, the plan source, the applier and its verify step,
the workflow's stack mode, the commit status, the GitHub backend's status call and the IntentAgent in the live propose path. Run from
intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_flow.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

FLOW = ["tests/unit/test_ec2_flow.py"]
SCM = ["tests/unit/test_scm_status_and_writer.py", "tests/unit/test_ec2_flow.py", "tests/unit/test_scm_github.py"]
WORKFLOW = ["tests/unit/test_ec2_flow.py", "tests/unit/test_portal_pipeline.py", "tests/unit/test_portal_workflow.py"]
LIVE = ["tests/unit/test_live_propose_agent.py", "tests/unit/test_live.py"]

STACK = [
    ("writer: any security group name is accepted", [('tfvars.get("sg_name") != self.sg_name:', "False:")]),
    ("writer: several rules in one request are accepted", [("or len(rules) != 1:", "or len(rules) < 1:")]),
    ("writer: a port range is accepted", [('or rule.get("from_port") != rule.get("to_port"):', "or False:")]),
    ("writer: icmp is accepted", [('rule.get("protocol") not in ("tcp", "udp") or', 'rule.get("protocol") not in ("tcp", "udp", "icmp") or')]),
    ("writer: a world-open network is repaired before the plan sees it", [('"cidr": rule["cidr"]}}}', '"cidr": rule["cidr"].replace("0.0.0.0/0", "10.0.0.0/8")}}}')]),
    ("writer: the rule id is not made from the ticket", [("{rule_id(ticket):", '{"r1":')]),
    ("the request file is not under environments/sandbox/requests", [('REQUEST_DIR = "environments/sandbox/requests"', 'REQUEST_DIR = "requests"')]),
    ("any text is accepted as a ticket number", [('_TICKET = re.compile(r"[A-Z]{3,5}[0-9]{5,9}")', '_TICKET = re.compile(r".*")')]),
    ("declared rules accept extra keys", [("set(rule) <= _RULE_KEYS and", "True and")]),
    ("a plan is made without a created baseline", [("        if not self.baseline_ready():", "        if False:")]),
    ("stale request files stay in the requests folder", [('        for old in folder.glob("*.tfvars.json"):\n            old.unlink()', '        for old in []:\n            old.unlink()')]),
    ("applied requests are not kept in the plan", [("        for kept in self.applied_files():\n            shutil.copyfile", "        for kept in []:\n            shutil.copyfile")]),
    ("a ticket applied already is planned again", [("        if (folder / name).exists():", "        if False:")]),
    ("the plan is made without the baseline variable file", [("produce_plan(self.settings, self.env_dir, BASELINE_FILE,", "produce_plan(self.settings, self.env_dir, None,")]),
    ("apply: an attack case is treated as normal", [("is_attack=ctx.is_attack, runner=self._runner", "is_attack=False, runner=self._runner")]),
    ("apply: the applied request file is not kept", [("            (plans.applied_dir / Path(request_path(ctx.ticket)).name).write_bytes(ctx.file_bytes)", "            pass")]),
    ("verify: the approved rule need not be present", [('Check("the approved rule is present exactly once", actual.count(approved) == 1)', 'Check("the approved rule is present exactly once", True)')]),
    ("verify: extra rules are accepted", [("one and len(actual) == len(set(actual)) and set(actual) == expected", "True")]),
    ("verify: another source may be open", [("one and not other_sources and not world", "True")]),
    ("verify: a /0 range is not looked for", [('world = any(cidr.endswith("/0") for *_rest, cidr in actual)', "world = False")]),
    ("verify: the tag is not checked", [('tagged = any(t.get("Key") == TAG_KEY and t.get("Value") == TAG_VALUE for t in group.get("Tags", []))', "tagged = True")]),
    ("verify: the group's VPC is not checked", [('one and vpc_allowed(group.get("VpcId"), self.settings.allowed_vpc_ids)),', "one),")]),
    ("verify: IMDSv2 is not checked", [('and (inst.get("MetadataOptions") or {}).get("HttpTokens") == "required"', "and True")]),
    ("verify: the instance's group is not checked", [('and groups == [group["GroupId"]]', "and True")]),
    ("verify: the instance type is not checked", [('instance_type_allowed(inst.get("InstanceType"), self.settings.allowed_instance_types)', "True")]),
    ("verify: the instance's VPC is not checked", [('return (vpc_allowed(inst.get("VpcId"), self.settings.allowed_vpc_ids) and', "return (True and")]),
    ("verify: no instance at all passes", [('if len(found) != 1 or not group.get("GroupId"):', 'if len(found) > 1 or not group.get("GroupId"):')]),
    ("verify: terminated instances are looked at", [('_LIVE_STATES = "pending,running,stopping,stopped"', '_LIVE_STATES = "pending,running,stopping,stopped,terminated"')]),
    ("verify: a failed describe raises", [("        except Exception:  # noqa: BLE001 - verification must not raise; a failure is a failed check\n            return [Check(\"the resources could be read\", False)]", "        except ZeroDivisionError:\n            return [Check(\"the resources could be read\", False)]")]),
]

WORK = [
    ("the plan is made from our rendering, not the pull request's bytes", [("            data = pr.file_bytes  # the plan is made from the content of the pull request, not from what was rendered here", "            pass")]),
    ("a failure status is not posted", [("        if current is not None:\n            self._post_status(number, current.head_sha, passed, tuple(codes))", "        if current is not None and passed:\n            self._post_status(number, current.head_sha, passed, tuple(codes))")]),
    ("the status goes on the wrong commit", [("self._post_status(number, current.head_sha, passed, tuple(codes))", 'self._post_status(number, "0" * 40, passed, tuple(codes))')]),
    ("a changed pull request is not noticed", [('if current is None or current.head_sha != rec.pr.get("head_sha") or hashlib.sha256(current.file_bytes).hexdigest() != rec.pr.get("file_sha256"):', "if False:")]),
    ("the provenance record is not made", [("                    self._record_provenance(number, current)  # binds this plan to the head commit and the exact file", "                    pass")]),
    ("an attack case gets a pull request", [("        if self.scm is not None and not attack:", "        if self.scm is not None:")]),
    ("an intent the portal did not propose is treated as the form's", [("attack = bool(rec.attack or rec.matches_form is not True)", "attack = bool(rec.attack)")]),
    ("a plan failure posts no status", [('            if pr is not None:\n                self._post_status(number, pr.head_sha, False, ("PLAN_FAILED",))', "            if False:\n                self._post_status(number, pr.head_sha, False, (\"PLAN_FAILED\",))")]),
    ("a merged head commit is not compared", [('if pr.head_sha != (rec.pr or {}).get("head_sha"):', "if False:")]),
    ("the gate result is ignored for the status", [("passed, codes, summary = bool(verdict.passed), list(verdict.codes), verdict.summary", "passed, codes, summary = True, list(verdict.codes), verdict.summary")]),
    ("a passing check does not move the ticket to PR_OPEN", [("        elif current is not None:\n            self._move(number, IGState.PR_OPEN)", "        elif current is not None:\n            pass")]),
    ("a failing check does not move the ticket to BLOCKED", [("        if not passed:\n            self._move(number, IGState.BLOCKED)", "        if not passed:\n            pass")]),
    ("an expressibility failure is not blocked", [('        except NotExpressible:\n            self._move(number, IGState.BLOCKED)', "        except NotExpressible:\n            pass")]),
    ("a status that cannot be posted stops the pipeline", [("        except Exception:  # noqa: BLE001 - a status that cannot be posted never stops the pipeline; the ticket says so", "        except ZeroDivisionError:")]),
]

SCM_TEXT = [
    ("the status text keeps anything that is not a code", [("if isinstance(c, str) and _CODE.fullmatch(c)]", "if isinstance(c, str)]")]),
    ("the status text may be longer than github accepts", [('("IntentGuard blocked: " + ",".join(kept))[:140] if kept', '("IntentGuard blocked: " + ",".join(kept)) if kept')]),
    ("the mock status is always success", [('"success" if passed else "failure", status_description(passed, codes)))', '"success", status_description(passed, codes)))')]),
]

GITHUB = [
    ("a status goes on any commit id", [('if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):', "if False:")]),
    ("the status context is another name", [('"context": STATUS_CONTEXT', '"context": "ci"')]),
    ("the status is always success", [('json={"state": "success" if passed else "failure",', 'json={"state": "success",')]),
    ("the writer is ignored for the path", [("path, branch = self._writer.path(ticket), self._branch(ticket)", "path, branch = request_file_name(ticket), self._branch(ticket)")]),
    ("a merge or review path is allowed", [('if re.search(r"/pulls/[0-9]+/(merge|reviews|requested_reviewers)", path):', "if False:")]),
]

LIVE_M = [
    ("a differing agent intent is not marked", [("attack=not matches_form))", "attack=False))")]),
    ("the agent intent is always taken as the form's", [("matches_form = canonical_json(intent) == form_text", "matches_form = True")]),
    ("no record is stored for a proposal", [("            store.put(replace(known, matches_form=matches_form, attack=not matches_form))", "            pass")]),
    ("a stored record is overwritten, not merged", [("            known = store.get(number) or Record(number, ref.sys_id)", "            known = Record(number, ref.sys_id)")]),
]

PIPE = [
    ("advance writes without --apply", [('        if not args.apply:\n            out("DRY RUN: advance would', '        if False:\n            out("DRY RUN: advance would')]),
    ("sync applies with only one of the two flags", [("        if not (args.apply and args.confirmed):", "        if not args.apply:")]),
    ("cleanup-ticket deletes without --apply", [("    if not args.apply:  # cleanup-ticket", "    if False:  # cleanup-ticket")]),
    ("a ticket number is not checked", [("    if not re.fullmatch(RITM, args.number):", "    if False:")]),
    ("preflight ignores a wrong AWS account", [('ok &= _line(out, "FAIL", "the AWS caller identity is on ALLOWED_AWS_ACCOUNT_IDS", str(problem))', 'ok &= _line(out, "OK", "the AWS caller identity is on ALLOWED_AWS_ACCOUNT_IDS", str(problem))')]),
    ("preflight does not need the model", [('return _line(out, "OK" if present else "FAIL", f"the model', 'return _line(out, "OK", f"the model')]),
    ("preflight does not need the stack files in the repository", [('ok &= _line(out, "OK" if present else "FAIL", "the infrastructure repository holds environments/sandbox"', 'ok &= _line(out, "OK", "the infrastructure repository holds environments/sandbox"')]),
    ("preflight does not need a target of aws", [('ok &= _line(out, "OK" if target.target == AWS else "FAIL", "TARGET is aws"', 'ok &= _line(out, "OK", "TARGET is aws"')]),
]

if __name__ == "__main__":
    codes = [
        run("portal/ec2_stack.py", FLOW, STACK),
        run("portal/workflow.py", WORKFLOW, WORK),
        run("portal/scm.py", SCM, SCM_TEXT),
        run("portal/scm_github.py", SCM, GITHUB),
        run("servicenow/live.py", LIVE, LIVE_M),
        run("tools/e2e_live_pipeline.py", ["tests/unit/test_e2e_live_pipeline.py"], PIPE),
    ]
    sys.exit(1 if any(codes) else 0)
