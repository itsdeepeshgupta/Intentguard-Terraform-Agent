"""Mutation checks for intentguard/gate.py and intentguard/plan_source.py (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_gate.py
Each mutation breaks the gate the way its rules forbid; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

GATE = "intentguard/gate.py"
SOURCE = "intentguard/plan_source.py"
TESTS = [
    "tests/unit/test_gate.py",
    "tests/contract/test_gate_scenarios.py",
    "tests/unit/test_gate_isolation.py",
    "tests/unit/test_target_isolation.py",
]
PASS_EXPR = "    passed = bool(approval is not None and approval.passed and match is not None and match.ok and not gate_codes)"

GATE_MUTATIONS = [
    ("skip the matcher (the plan is never checked)", [("            match = match_sg_port(intent, plan_json, spec)", "            match = MatchVerdict(())")]),
    ("skip the approval check (always approved)", [("        approval: Verdict | None = verify_approval(evidence)", "        approval: Verdict | None = Verdict(True, ())")]),
    ("OR instead of AND", [(PASS_EXPR, "    passed = bool(approval is not None and (approval.passed or (match is not None and match.ok)))")]),
    ("only the approval counts", [(PASS_EXPR, "    passed = bool(approval is not None and approval.passed)")]),
    ("only the matcher counts", [(PASS_EXPR, "    passed = bool(match is not None and match.ok)")]),
    ("gate codes do not block", [(PASS_EXPR, "    passed = bool(approval is not None and approval.passed and match is not None and match.ok)")]),
    ("a missing matcher verdict passes", [(PASS_EXPR, "    passed = bool(approval is not None and approval.passed and (match is None or match.ok) and not gate_codes)")]),
    ("swallow an exception as a pass", [("    except Exception:  # fail closed\n        return _blocked()", "    except Exception:  # fail closed\n        return GateVerdict(True, None, None, (), (), 'PASS')")]),
    ("an exception is not caught", [("    except Exception:  # fail closed\n        return _blocked()", "    except ZeroDivisionError:  # fail closed\n        return _blocked()")]),
    ("an approval exception is swallowed as approved", [("        approval = None\n        gate_codes.append(GATE_ERROR)", "        approval = Verdict(True, ())")]),
    ("a matcher exception is swallowed as a pass", [("        except Exception:\n            gate_codes.append(GATE_ERROR)\n\n    passed", "        except Exception:\n            match = MatchVerdict(())\n\n    passed")]),
    ("a parse exception is swallowed", [("        except Exception:\n            intent = None\n            gate_codes.append(GATE_ERROR)", "        except Exception:\n            intent = None")]),
    ("a wrong evidence type is accepted", [("    if not isinstance(evidence, ApprovalEvidence):\n        return _blocked()\n", "")]),
    ("the hash check is dropped", [("        if intent is not None and (evidence.binding is None or intent_hash(intent) != evidence.binding.bound_hash):\n            gate_codes.append(GATE_INTENT_MISMATCH)", "        pass")]),
    ("the hash check ignores a missing binding", [("(evidence.binding is None or intent_hash(intent) != evidence.binding.bound_hash)", "(evidence.binding is not None and intent_hash(intent) != evidence.binding.bound_hash)")]),
    ("the hash check compares nothing (always equal)", [("intent_hash(intent) != evidence.binding.bound_hash", "False")]),
    ("the matcher runs on an unvalidated intent (parse skipped when the approval is fooled)", [("            intent = parse_intent_json(evidence.intent_text or \"\")  # the one parse; the matcher gets this object", "            intent = Intent.model_construct(**__import__('json').loads(evidence.intent_text or '{}'))")]),
    ("the matcher runs even when the intent is untrusted", [("    if approval is not None and not (approval_reasons & INTENT_REASONS):", "    if approval is not None:")]),
    ("an intent-related reason does not stop the matcher (NO_BINDING left out)", [("        ApprovalReason.NO_BINDING,\n", "")]),
    ("an intent-related reason does not stop the matcher (HASH_MISMATCH left out)", [("        ApprovalReason.HASH_MISMATCH,\n", "")]),
    ("an intent-related reason does not stop the matcher (INTENT_REWRITTEN left out)", [("        ApprovalReason.INTENT_REWRITTEN,\n", "")]),
    ("the no-trusted-intent code is not reported", [("        gate_codes.append(GATE_NO_TRUSTED_INTENT)", "        pass")]),
    ("the matcher is skipped when the approval fails for another reason", [("    if approval is not None and not (approval_reasons & INTENT_REASONS):", "    if approval is not None and approval.passed:")]),
    ("the spec is not passed on", [("match_sg_port(intent, plan_json, spec)", "match_sg_port(intent, plan_json)")]),
    ("the matcher codes are left out of the codes", [("            + [r.code for r in (match.reasons if match else ())]\n", "")]),
    ("the approval codes are left out of the codes", [("            [r.value for r in (approval.reasons if approval else ())]\n            + ", "            []\n            + ")]),
    ("the summary leaks the reason detail (plan-derived text)", [("text = reason.code + _safe_address(reason.address)", "text = reason.code + ':' + reason.detail + _safe_address(reason.address)")]),
    ("the summary echoes any address", [("    return \"@\" + address if _ADDRESS.fullmatch(address) else \"@<address>\"", "    return \"@\" + address")]),
    ("the address pattern is only a prefix match", [("_ADDRESS.fullmatch(address)", "_ADDRESS.match(address)")]),
    ("the summary list is not cut", [("seen[:_MAX_SUMMARY_ITEMS]", "seen")]),
    ("a PASS summary is shown for a blocked verdict", [("    if passed:\n        return \"PASS: approval and plan both match\"", "    if True:\n        return \"PASS: approval and plan both match\"")]),
    ("the gate imports the target module", [("import re\n", "import re\nfrom intentguard.target import TargetSettings\n")]),
    ("the gate imports the terraform runner", [("import re\n", "import re\nfrom intentguard import terraform_runner\n")]),
    ("the gate imports the plan source", [("import re\n", "import re\nfrom intentguard import plan_source\n")]),
    ("the gate imports ticket text", [("import re\n", "import re\nfrom intentguard.ticket_source import Ticket\n")]),
]

SOURCE_MUTATIONS = [
    ("plans are produced for any target", [("    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):", "    if False:")]),
    ("only the target is checked, not the endpoint", [("    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):", "    if settings.target != LOCALSTACK:")]),
    ("only the endpoint is checked, not the target", [("    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):", "    if not _is_loopback_endpoint(settings.endpoint):")]),
    ("init is skipped", [("    runner.init(settings, workdir, **kw)\n", "")]),
    ("plan is skipped", [("    runner.plan(settings, workdir, PLAN_FILE, var_file, **kw)\n", "")]),
    ("the var file is dropped", [("runner.plan(settings, workdir, PLAN_FILE, var_file, **kw)", "runner.plan(settings, workdir, PLAN_FILE, None, **kw)")]),
    ("an apply is added", [("    return runner.show_json(settings, workdir, PLAN_FILE, **kw)", "    runner.apply(settings, workdir, PLAN_FILE, **kw)\n    return runner.show_json(settings, workdir, PLAN_FILE, **kw)")]),
]

code = run(GATE, TESTS, GATE_MUTATIONS)
code |= run(SOURCE, TESTS + ["tests/unit/test_plan_source.py"], SOURCE_MUTATIONS)
sys.exit(code)
