"""Mutation checks for the LocalStack tier (2026-12-02): loopback-only, one baseline, saved plan only, attack refused, verify against the approved intent, the driver's flags.
Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_ls.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_localstack_tier.py"]

STACK = [
    ("a non-loopback endpoint is accepted", [("    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):", "    if settings.target != LOCALSTACK:")]),
    ("another target is accepted", [("    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):", "    if not _is_loopback_endpoint(settings.endpoint):")]),
    ("the baseline is applied every time", [('        if not (work / "terraform.tfstate").is_file():', "        if True:")]),
    ("the baseline is never applied", [('        if not (work / "terraform.tfstate").is_file():', "        if False:")]),
    ("an attack case is applied", [("        if ctx.is_attack:", "        if False:")]),
    ("a missing saved plan does not stop the apply", [("            if not (work / PLAN_FILE).is_file():", "            if False:")]),
    ("a missing context is applied", [("        if ctx is None:\n            return ApplyResult(False, \"no apply context\")", "        if False:\n            return ApplyResult(False, \"no apply context\")")]),
    ("the group need not exist", [('Check("the security group exists on LocalStack", len(groups) == 1)', 'Check("the security group exists on LocalStack", True)')]),
    ("the approved rule need not be present", [('Check("the approved rule is present exactly once", actual.count(approved) == 1)', 'Check("the approved rule is present exactly once", True)')]),
    ("other rules are accepted", [('Check("it is the only rule", actual == [approved])', 'Check("it is the only rule", True)')]),
    ("a /0 source is accepted", [('not any(c.endswith("/0") for *_rest, c in actual)', "True")]),
    ("another source type is accepted", [("len(groups) == 1 and not other and", "len(groups) == 1 and")]),
    ("a failed describe raises", [("        except Exception:  # noqa: BLE001 - verification must not raise\n            return [Check(\"the resources could be read\", False)]", "        except ZeroDivisionError:\n            return [Check(\"the resources could be read\", False)]")]),
]

TOOL = [
    ("run applies with only one flag", [("    if not (args.apply and args.confirmed):", "    if not args.apply:")]),
    ("a ticket number is not checked", [("    if not re.fullmatch(RITM, args.number):", "    if False:")]),
    ("run goes on without a pull request", [('    if rec is None or rec.pr_state != "open":', "    if False:")]),
    ("preflight accepts another target", [('"OK" if target.target == LOCALSTACK else "FAIL", "TARGET is localstack"', '"OK", "TARGET is localstack"')]),
    ("preflight accepts an unhealthy LocalStack", [('"OK" if health.status_code == 200 else "FAIL", "LocalStack answers', '"OK", "LocalStack answers')]),
    ("preflight accepts a missing tool", [('"OK" if which(tool) else "FAIL"', '"OK"')]),
]

if __name__ == "__main__":
    sys.exit(1 if any([run("portal/localstack_stack.py", T, STACK), run("tools/e2e_localstack_ec2_flow.py", T, TOOL)]) else 0)
