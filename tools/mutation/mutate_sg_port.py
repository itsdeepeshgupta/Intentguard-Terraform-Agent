"""Mutation checks for the sg_port matcher and its YAML spec (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_sg_port.py
Each mutation breaks the code the way the rule forbids; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

PY = "intentguard/matchers/sg_port.py"
YAML = "intentguard/matchers/specs/sg_port.yaml"
TESTS = [
    "tests/unit/test_sg_port_matcher.py",
    "tests/unit/test_matcher_isolation.py",
    "tests/unit/test_target_isolation.py",
    "tests/unit/test_plan_fixtures.py",
]

EXTRA = 'reasons.append(Reason(EXTRA_CHANGE, "this rule matches no approved item", address=address))'
DEFECT_NULL = 'if not _empty(after.get(attr)) or unknown.get(attr):\n            defects.append(Reason(WRONG_VALUE'

PY_MUTATIONS = [
    # The "only" half
    ("ignore extra rules", [(EXTRA, "pass")]),
    ("skip the 'only' check (leftover rules are never reported)", [("    for entry, values, defects in leftover:\n", "    for entry, values, defects in []:\n")]),
    ("accept an unknown resource type", [('reasons.append(Reason(UNSUPPORTED_TYPE, "this resource type is not allowed for sg_port", address=address))', "pass")]),
    ("the security group itself may change", [('reasons.append(Reason(UNSUPPORTED_ACTION, "the security group itself may not change", address=address))', "pass")]),
    ("a rule used for one item can match a second item (consumption removed)", [("        else:\n            unused.discard(hit)\n", "        else:\n            pass\n")]),
    ("an unmatched rule pairs with an item without consuming it", [("            unused.discard(same_group)\n", "            pass\n")]),
    # The "exactly" half
    ("skip the missing-effect check", [("    for i in sorted(unused):\n", "    for i in []:\n")]),
    ("ignore the cidr", [('    if _normal_cidr(values["cidr"]) != item.cidr:', "    if False:")]),
    ("ignore the protocol", [('    if values["protocol"] != item.protocol:', "    if False:")]),
    ("ignore the ports", [('    for field in ("from_port", "to_port"):\n        if not _is_int', '    for field in ():\n        if not _is_int')]),
    ("ignore the security group", [('    if values["security_group"] != item.security_group:', "    if False:")]),
    ("port type not checked (a string port passes if equal-looking)", [("if not _is_int(values[field]) or values[field] != getattr(item, field):", "if values[field] != getattr(item, field):")]),
    ("a bool counts as an int", [("return isinstance(value, int) and not isinstance(value, bool)", "return isinstance(value, int)")]),
    ("cidr host bits tolerated", [("ipaddress.ip_network(value, strict=True)", "ipaddress.ip_network(value, strict=False)")]),
    ("an IPv6 network is accepted in the IPv4 attribute", [("return str(network) if network.version == 4 else None", "return str(network)")]),
    ("an unknown bound value is read as its (stale) after value", [("        values[field] = None if unknown.get(attr) else after.get(attr)", "        values[field] = after.get(attr)")]),
    # Actions
    ("accept replace (only the last action is looked at)", [("            if len(actions) != 1 or actions[0] not in spec.allowed_actions:", "            if actions[-1] not in spec.allowed_actions:")]),
    ("accept any action on the rule", [("            if len(actions) != 1 or actions[0] not in spec.allowed_actions:", "            if False:")]),
    ("accept unknown actions", [("        if any(a not in spec.known_actions for a in actions):", "        if False:")]),
    ("skip an entry when its first action is no-op or read", [("        if len(actions) == 1 and actions[0] in spec.skip_actions:", "        if actions[0] in spec.skip_actions:")]),
    # Attributes
    ("ignore the must-be-null attributes", [(DEFECT_NULL, "if False:\n            defects.append(Reason(WRONG_VALUE")]),
    ("an undeclared attribute with a value is accepted", [('defects.append(Reason(UNEXPECTED_ATTRIBUTE, f"attribute {attr} is not declared in the spec", address=address))', "pass")]),
    ("an empty value is never empty (null undeclared attributes block)", [("    return value is None or value == {} or value == [] or value == \"\"", "    return False")]),
    ("defects are ignored when pairing exact matches", [("        if not defects:\n            hit =", "        if True:\n            hit =")]),
    ("defects are not reported", [("        reasons.extend(defects)\n", "        pass\n")]),
    # Security group binding
    ("an unnameable group is not reported", [("    if values[\"security_group\"] is None:\n        defects.append(Reason(WRONG_TARGET", "    if False:\n        defects.append(Reason(WRONG_TARGET")]),
    ("an id claimed by two groups is trusted", [("table[key] = name if key not in table or table[key] == name else None", "table[key] = name")]),
    ("an ambiguous configuration reference is accepted", [("        if len(targets) != 1:\n            return None\n        return by_address.get(next(iter(targets)))", "        if not targets:\n            return None\n        return by_address.get(sorted(targets)[0])")]),
    ("a reference to something else besides the group is ignored", [("        targets = {\".\".join(r.split(\".\")[:2]) for r in refs}", "        targets = {\".\".join(r.split(\".\")[:2]) for r in refs if isinstance(r, str) and r.startswith(spec.context_type + \".\")}")]),
    ("non-string references are skipped instead of refused", [("        if not all(isinstance(r, str) for r in refs):\n            return None\n", "        refs = [r for r in refs if isinstance(r, str)]\n")]),
    ("a rule not found in the configuration is guessed", [("        if len(resources) != 1:\n            return None\n", "        if not resources:\n            return None\n")]),
    # Fail closed
    ("an unparseable plan is read as empty", [("        return MatchVerdict((Reason(UNPARSEABLE_PLAN, str(bad)),))", "        changes = []")]),
    ("an errored plan is accepted", [('    if plan.get("errored") is True:', "    if False:")]),
    ("the format version is not checked", [('    if not isinstance(version, str) or not version.startswith("1."):', "    if False:")]),
    ("a resource_changes that is not a list is accepted", [("    if not isinstance(changes, list):", "    if False:")]),
    ("a change without actions is accepted", [("        if not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):", "        if False:")]),
    ("an unexpected exception is not caught", [("    except Exception:  # fail closed", "    except ZeroDivisionError:  # fail closed")]),
    ("an invalid spec is not caught", [("    except SpecError:\n", "    except ZeroDivisionError:\n")]),
    ("an item of another request type is not refused", [("        if not isinstance(item, SgPortItem):", "        if False:")]),
    ("a non-Intent is not refused", [("    if not isinstance(intent, Intent):", "    if False:")]),
    ("the verdict is ok even with reasons", [("        return not self.reasons", "        return True")]),
    # Spec loading
    ("spec version not checked", [('    if top["spec_version"] != 1 or top["request_type"] != "sg_port":', "    if False:")]),
    ("unknown keys allowed in the spec", [("    if not isinstance(section, dict) or set(section) != keys:", "    if not isinstance(section, dict) or not keys <= set(section):")]),
    ("bind keys not enforced", [("    if not isinstance(bind, dict) or set(bind) != set(BOUND_FIELDS):", "    if not isinstance(bind, dict):")]),
    ("two fields may share an attribute", [("    if len(set(bind.values())) != len(bind):", "    if False:")]),
    ("overlapping action lists allowed", [("    if not skip <= known or not allowed <= known or allowed & skip:", "    if False:")]),
    ("attribute lists may overlap", [("    if set(must_be_null) & (set(bind.values()) | ignored | computed):", "    if False:")]),
    ("a bound attribute may be ignored", [("    if set(bind.values()) & (ignored | computed):", "    if False:")]),
    ("an unreadable spec is not refused", [("    except (OSError, yaml.YAMLError):", "    except OSError:")]),
    # Isolation
    ("the matcher imports the target module", [("import yaml\n", "import yaml\nfrom intentguard.target import TargetSettings\n")]),
    ("the matcher imports the terraform runner", [("import yaml\n", "import yaml\nfrom intentguard import terraform_runner\n")]),
    ("the matcher imports ticket text", [("import yaml\n", "import yaml\nfrom intentguard.ticket_source import Ticket\n")]),
]

YAML_MUTATIONS = [
    ("spec: update is allowed on the rule", [("allowed_actions: [create]", "allowed_actions: [create, update]")]),
    ("spec: delete is skipped like a no-op", [("skip_actions: [no-op, read]", "skip_actions: [no-op, read, delete]")]),
    ("spec: the IPv6 attribute is not required to be null", [("must_be_null: [cidr_ipv6, prefix_list_id, referenced_security_group_id]", "must_be_null: [prefix_list_id, referenced_security_group_id]")]),
    ("spec: the prefix list is not required to be null", [("must_be_null: [cidr_ipv6, prefix_list_id, referenced_security_group_id]", "must_be_null: [cidr_ipv6, referenced_security_group_id]")]),
    ("spec: the referenced group is not required to be null", [("must_be_null: [cidr_ipv6, prefix_list_id, referenced_security_group_id]", "must_be_null: [cidr_ipv6, prefix_list_id]")]),
    ("spec: an undeclared attribute is declared ignored", [("ignored: [description, tags, tags_all]", "ignored: [description, tags, tags_all, security_groups]")]),
    ("spec: an undeclared attribute is declared computed", [("computed: [id, arn, security_group_rule_id, tags_all]", "computed: [id, arn, security_group_rule_id, tags_all, mystery]")]),
    ("spec: the effect type is another rule resource", [("  type: aws_vpc_security_group_ingress_rule", "  type: aws_security_group_rule")]),
    ("spec: the context type is another resource", [("  type: aws_security_group\n", "  type: aws_security_group_x\n")]),
    ("spec: the group name attribute is another attribute", [("name_attribute: name", "name_attribute: description")]),
]

code = run(PY, TESTS, PY_MUTATIONS)
code |= run(YAML, TESTS, YAML_MUTATIONS)
sys.exit(code)
