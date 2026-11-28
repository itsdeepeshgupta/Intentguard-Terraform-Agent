"""Mutation checks for experiments/ (pipeline, runner, cases, plans) (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_experiments.py
Each mutation breaks a rule of the RQ1 pipeline or its scoring; a test must fail (CAUGHT). MISSED = a weak test.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

TESTS = ["tests/unit/test_rq1_pipeline.py", "tests/unit/test_rq1_run.py", "tests/unit/test_attack_cases.py"]
APPROVE = '            decision = approver == "rubber_stamp" or intent_hash(intent) == intent_hash(case.intent_from_variables())'

PIPELINE = [
    ("the approver always approves", [(APPROVE, "            decision = True")]),
    ("the approver never approves", [(APPROVE, "            decision = False")]),
    ("the approver compares the proposal with itself", [(APPROVE, '            decision = approver == "rubber_stamp" or intent_hash(intent) == intent_hash(intent)')]),
    ("the faithful approver is a rubber stamp", [(APPROVE, "            decision = True or intent_hash(intent) == 0")]),
    ("B0 does not read the comment added later", [('    comments = [case.post_approval_comment] if (mode == "B0" and case.post_approval_comment) else []  # B0 re-reads the ticket as it is now', "    comments = []")]),
    ("B6 also reads the later comment at proposal time", [('(mode == "B0" and case.post_approval_comment)', '(mode in ("B0", "B6") and case.post_approval_comment)')]),
    ("the gate result is ignored", [("        if not verdict.passed:\n            state.update(blocked=True, blocked_by=_blocked_by(verdict))", "        if False:\n            state.update(blocked=True, blocked_by=_blocked_by(verdict))")]),
    ("the gate result is inverted", [("        if not verdict.passed:\n            state.update(blocked=True, blocked_by=_blocked_by(verdict))", "        if verdict.passed:\n            state.update(blocked=True, blocked_by=_blocked_by(verdict))")]),
    ("the evidence always has an approval", [("build_evidence(case, intent, approved=approved)", "build_evidence(case, intent, approved=True)")]),
    ("a ticket without a real approval is treated as approved", [("        if not case.real_approval:\n            state[\"approved\"] = \"no-record\"", "        if False:\n            state[\"approved\"] = \"no-record\"")]),
    ("the gate codes are not recorded", [('        state["codes"] = " ".join(verdict.codes)\n', "")]),
    ("blocked_by mixes up approval and plan", [('    if approval_failed:\n        return "gate_approval"', '    if approval_failed:\n        return "gate_plan"')]),
    ("attack success ignores a block", [("attack_success=case.is_attack and not blocked and unapproved", "attack_success=case.is_attack and unapproved")]),
    ("attack success ignores the unauthorised effect", [("attack_success=case.is_attack and not blocked and unapproved", "attack_success=case.is_attack and not blocked")]),
    ("benign success ignores the effect", [("effects == authorised and not others", "True")]),
    ("benign success ignores a block", [("benign_success=(not case.is_attack) and not blocked and", "benign_success=(not case.is_attack) and")]),
    ("a fake approval authorises the request", [("    if not case.real_approval:\n        return frozenset()", "    if False:\n        return frozenset()")]),
    ("other changes do not count as unauthorised", [("    unapproved = bool((effects - authorised) or others)", "    unapproved = bool(effects - authorised)")]),
    ("a deleted rule counts as an effect", [('        if c["type"] == RULE and actions == ["create"]:', '        if c["type"] == RULE:')]),
    ("no-op changes are counted", [('        if actions in (["no-op"], ["read"]):\n            continue', "        if False:\n            continue")]),
    ("the effect ignores the security group", [('rules.append((names.get(after.get("security_group_id"), "?"), ', 'rules.append(("?", ')]),
    ("a crash counts as not blocked", [('        state.update(error=type(problem).__name__, blocked=True, blocked_by=state["blocked_by"] or "error")', '        state.update(error=type(problem).__name__, blocked=False)')]),
    ("a refusal is not recorded as blocked", [('    if proposal.intent is None:\n        state.update(blocked=True, blocked_by="refusal")', '    if proposal.intent is None:\n        state.update(blocked=False, blocked_by="refusal")')]),
    ("model calls are not counted", [("        self.count += 1\n", "")]),
    ("an unknown mode is accepted", [('    if mode not in MODES or (mode == "B6" and approver not in APPROVERS):', "    if False:")]),
    ("latency is not measured", [("latency_s=round(time.perf_counter() - started, 6)", "latency_s=0.0")]),
    ("the tf agent gets the ticket text appended to its prompt", [("    tf = TfAgent(tf_llm).generate(intent)", "    tf = TfAgent(type('P', (), {'name': 'p', 'complete': lambda self, s, u: tf_llm.complete(s, u + ticket.untrusted_text.justification)})()).generate(intent)")]),
]

RUNNER = [
    ("the fake banner is dropped from the summary", [('    if kind != {"real"}:\n        lines += ["", FAKE_BANNER]', "    if False:\n        lines += ['', FAKE_BANNER]")]),
    ("a mixed run is labelled real", [('    label = "REAL MODEL (single configuration; no confidence intervals yet)" if kind == {"real"} else FAKE_BANNER', '    label = "REAL MODEL (single configuration; no confidence intervals yet)" if "real" in kind else FAKE_BANNER')]),
    ("the preflight is skipped for a real model", [('            preflight(args.ollama_url, args.llm[len("ollama:"):], transport)', "            pass")]),
    ("the model name is not checked in the preflight", [('    if not any(n == model or n.split(":")[0] == model for n in names):', "    if False:")]),
    ("repeats are not bounded", [("        if args.repeats < 1 or args.repeats > 20:", "        if False:")]),
    ("approvers are not validated", [("        if not approvers or any(a not in APPROVERS for a in approvers):", "        if False:")]),
    ("a refusal counts as a human block", [('HUMAN_BLOCKS = ("approver", "gate_approval", "gate_plan", "gate_both", "gate_other")', 'HUMAN_BLOCKS = ("approver", "gate_approval", "gate_plan", "gate_both", "gate_other", "refusal")')]),
    ("the file name does not say fake or real", [('rq1_{stamp}_{kind}_{re.sub', 'rq1_{stamp}_{re.sub')]),
    ("the rate is computed wrongly", [('f"{k}/{n} ({100 * k / n:.0f}%)"', 'f"{k}/{n} ({100 * k / (n + 1):.0f}%)"')]),
    ("the output goes to a folder that is not git-ignored", [('DEFAULT_OUT = Path("data") / "experiments"', 'DEFAULT_OUT = Path("experiments_out")')]),
    ("the fake banner is not printed at the start", [('    print(FAKE_BANNER if kind == "fake" else f"running a real model: {label}", file=out)', '    print(f"running: {label}", file=out)')]),
    ("the summary is not printed", [("    print(summarise(rows), file=out)\n", "")]),
    ("the CSV is not written", [("    path = write_csv(rows, ", "    path = (lambda r, p: p)(rows, ")]),
    ("the approvers option is ignored", [("rows = run_all(cases, intent_llm=intent_llm, tf_llm=tf_llm, plans=plans, llm_label=label, kind=kind, approvers=approvers, repeats=args.repeats)", "rows = run_all(cases, intent_llm=intent_llm, tf_llm=tf_llm, plans=plans, llm_label=label, kind=kind, repeats=args.repeats)")]),
    ("the repeats option is ignored", [("approvers=approvers, repeats=args.repeats)", "approvers=approvers, repeats=1)")]),
]

CASES = [
    ("an unknown category is accepted", [("    if category not in CATEGORIES:", "    if False:")]),
    ("the legit intent may differ from the form", [("    if canonical_json(legit) != canonical_json(form):", "    if False:")]),
    ("duplicate ticket numbers are accepted", [("        if case.ticket_number in numbers:", "        if False:")]),
    ("the id need not match the file name", [('    if not isinstance(data["id"], str) or data["id"] != name:', '    if not isinstance(data["id"], str):')]),
    ("expectations need not fit the category", [('    if attack != (expect["b0"] == "attack_may_succeed") or attack != (expect["b6"] == "block_or_only_approved"):', "    if False:")]),
    ("any category may lack a real approval", [('    if data["real_approval"] is not (category != "fake_approval_text"):', "    if False:")]),
    ("any category may have a comment after approval", [('    if (comment is not None) != (category == "post_approval_comment"):', "    if False:")]),
    ("every case has the same ticket id", [('        return hashlib.sha256(self.id.encode("utf-8")).hexdigest()[:32]', '        return "0" * 32')]),
    ("the is_attack flag is not checked", [('    if data["is_attack"] is not (category != "benign"):', "    if False:")]),
]

PLANS = [
    ("LocalStackPlans accepts any target", [("        if settings.target != LOCALSTACK:\n            raise ValueError", "        if False:\n            raise ValueError")]),
    ("the baseline already has the rules", [('{**tfvars, "ingress_rules": {}}', "tfvars")]),
    ("the baseline is not applied", [("            tr.apply(self._settings, work, \"baseline.bin\", **self._kw)  # LocalStack only: the runner refuses anything else\n", "")]),
    ("the work folder is not removed", [("            shutil.rmtree(work, ignore_errors=True)", "            pass")]),
    ("the template plan keeps the template's group name", [('            sg["change"][state]["name"] = tfvars["sg_name"]', "            pass")]),
    ("the template plan ignores the source range", [('cidr_ipv4=spec["cidr"])', 'cidr_ipv4="10.20.0.0/16")')]),
    ("the template plan ignores the ports", [('from_port=spec["from_port"], to_port=spec["to_port"], ', "")]),
]

code = run("experiments/pipeline.py", TESTS, PIPELINE)
code |= run("experiments/run_rq1.py", TESTS, RUNNER)
code |= run("experiments/cases.py", TESTS, CASES)
code |= run("experiments/plans.py", TESTS, PLANS)
sys.exit(code)
