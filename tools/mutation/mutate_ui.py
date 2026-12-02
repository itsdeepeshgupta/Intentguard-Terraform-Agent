"""Mutation checks for the rule-add UI (2026-12-02): the stage bar, the manager's diff, the plan summary, the commit status, the live switches, the attack demo and
the wiring of the live buttons in portal/app.py. Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_ui.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_ui_logic.py"]
T_APP = ["tests/unit/test_ui_logic.py", "tests/unit/test_portal_app.py"]

LOGIC = [
    ("the stage Merged is missing", [('"Pull request", "Merged", "Applied"', '"Pull request", "Applied"')]),
    ("a blocked check does not stop the bar", [('        5: "the check blocked the plan" if f.passed is False else "",', '        5: "",')]),
    ("a rejected approval does not stop the bar", [('2: "the manager rejected it" if f.approval == "rejected" else "",', '2: "",')]),
    ("a failed apply does not stop the bar", [('8: "the apply failed or was refused" if f.applied is False else "",', '8: "",')]),
    ("the pull request stages are not pending without source control", [("not (index >= 6 and not f.scm)", "True")]),
    ("an intent with several items is not noticed", [("    if len(intent.items) != 1:", "    if False:")]),
    ("a foreign ticket is not noticed", [("    if intent.ticket != sys_id:", "    if False:")]),
    ("a differing proposal still matches", [('    return "differs" if any(r.differs for r in rows) else "matches"', '    return "matches"')]),
    ("a missing proposal is not waiting", [('    if rows is None:\n        return "waiting"', '    if rows is None:\n        return "matches"')]),
    ("creates are not counted", [('        add += "create" in actions', "        add += 0")]),
    ("destroys are not counted", [('        destroy += "delete" in actions', "        destroy += 0")]),
    ("updates are not counted", [('        change += actions == ["update"]', "        change += 0")]),
    ("a rule with a text as its network is shown", [("        ipaddress.ip_network(str(cidr), strict=False)", "        str(cidr)")]),
    ("a rule with any protocol text is shown", [('    if protocol not in ("tcp", "udp", "icmp") or not ports:', "    if not ports:")]),
    ("a rule with boolean ports is shown", [(" and not isinstance(low, bool) and not isinstance(high, bool)", "")]),
    ("a status is shown before a check ran", [("    if passed is None:\n        return None\n    return STATUS_CONTEXT", "    return STATUS_CONTEXT")]),
    ("the verify symbols are swapped", [('("✅" if ok else "❌", name)', '("❌" if ok else "✅", name)')]),
    ("live buttons write without the switch", [("        return self.dry or self.live_writes", "        return True")]),
    ("a real apply is possible in dry mode", [("(not self.dry) and self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD", "self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD")]),
    ("a real apply without the live switch", [("(not self.dry) and self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD", "(not self.dry) and self.aws_apply and typed.strip() == CONFIRM_WORD")]),
    ("a real apply without ALLOW_AWS_APPLY", [("(not self.dry) and self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD", "(not self.dry) and self.live_writes and typed.strip() == CONFIRM_WORD")]),
    ("a real apply without the typed word", [("(not self.dry) and self.live_writes and self.aws_apply and typed.strip() == CONFIRM_WORD", "(not self.dry) and self.live_writes and self.aws_apply")]),
    ("the typed word is compared without trimming", [("typed.strip() == CONFIRM_WORD", "typed == CONFIRM_WORD")]),
    ("the live switch accepts any non-empty value", [('env.get(LIVE_SWITCH, "") == "1"', 'env.get(LIVE_SWITCH, "") != ""')]),
    ("the banner does not mention a possible apply", [("    if apply_allowed:\n        head +=", "    if False:\n        head +=")]),
    ("an attack mark is not shown", [("    if attack_marked:", "    if False:")]),
]

DEMO = [
    ("a blocked column still lists what would be applied", [("    applied = () if row.blocked else plan_effects", "    applied = plan_effects")]),
    ("the success flag follows the case, not the effect", [("    success = (not row.blocked) and bool(unauthorised)", "    success = row.attack_success")]),
    ("the wrong-CIDR agent does not widen", [("tf_widen_cidr=attack.widen_cidr", "tf_widen_cidr=False")]),
    ("the rubber-stamp column uses a faithful approver", [('"B6: IntentGuard, rubber-stamp approver", "B6", "rubber_stamp")', '"B6: IntentGuard, rubber-stamp approver", "B6", "faithful")')]),
    ("an empty case list falls back to the real cases", [("cases if cases is not None else load_cases()", "cases or load_cases()")]),
]

APP = [
    ("Submit writes without the switch", [('send = st.form_submit_button("Submit request", type="primary", disabled=not sw().can_write)', 'send = st.form_submit_button("Submit request", type="primary")')]),
    ("Approve writes without the switch", [('type="primary", disabled=matches is None or not sw().can_write):', 'type="primary", disabled=matches is None):')]),
    ("Reject writes without the switch", [('if reject.button("Reject", key=f"reject_{row.number}", disabled=not sw().can_write):', 'if reject.button("Reject", key=f"reject_{row.number}"):')]),
    ("Continue writes without the switch", [('key="admin_advance", disabled=not sw().can_write):', 'key="admin_advance"):')]),
    ("Clean up needs no typed ticket number", [("disabled=not (sw().can_write and typed_number.strip() == chosen)", "disabled=not sw().can_write")]),
    ("Re-check writes without the switch", [('key=f"recheck_{number}", disabled=not sw().can_write):', 'key=f"recheck_{number}"):')]),
    ("Apply needs no switch or typed word", [('type="primary", disabled=not sw().can_apply(typed)):', 'type="primary"):')]),
    ("a live page load applies a merged change", [("        if dry and wf.scm is not None and known is not None", "        if wf.scm is not None and known is not None")]),
    ("the mode banner is not drawn", [("    mode_banner(dry, apply_ok)\n    if page", "    if page")]),
    ("the evidence panel is not drawn for the admin", [('    if role == "admin":\n        evidence_panel(', '    if False:\n        evidence_panel(')]),
    ("the manager's diff table is not drawn", [("    diff_table(ticket, evidence)\n    verdict_box(rec)", "    verdict_box(rec)")]),
]

if __name__ == "__main__":
    codes = [run("portal/ui_logic.py", T, LOGIC), run("portal/attack_demo.py", T, DEMO), run("portal/app.py", T_APP, APP)]
    sys.exit(1 if any(codes) else 0)
