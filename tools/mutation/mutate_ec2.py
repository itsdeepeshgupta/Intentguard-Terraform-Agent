"""Mutation checks for the EC2 stack (2026-11-29): the rule-add / resize / tagging matchers, the apply guard's instance rules, the
one-time baseline checks, the instance-type setting, and the baseline and teardown commands. Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_ec2.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_ec2_matchers.py", "tests/unit/test_ec2_guard.py", "tests/unit/test_apply_aws_ec2.py", "tests/unit/test_aws_guard.py", "tests/unit/test_gate.py"]

MATCHERS = [
    ("resize: the instance is not matched by name", [('            if tags.get(NAME_TAG) != item.instance:', "            if False:")]),
    ("resize: from_type is not checked", [('            if before.get("instance_type") != item.from_type:', "            if False:")]),
    ("resize: to_type is not checked", [('            if unknown.get("instance_type") or after.get("instance_type") != item.to_type:', "            if False:")]),
    ("an attribute that differs is ignored", [('        if before.get(attr) != after.get(attr):', "        if False:")]),
    ("an attribute unknown until apply is ignored", [('        if _any_true(unknown[attr]):', "        if False:")]),
    ("a create or replace is accepted as an update", [('        elif actions != ["update"]:', "        elif False:")]),
    ("another resource type is accepted", [('        elif entry["type"] != wanted_type:', "        elif False:")]),
    ("a second instance is not flagged", [('                reasons.append(Reason(EXTRA_CHANGE, "a second instance changes", address=address))', "                pass")]),
    ("a missing resize is not reported", [('            reasons.append(Reason(MISSING_EFFECT, "no planned instance update implements this approved item", item=0))', "            pass")]),
    ("an unknown public_ip is tolerated on a resize", [("TOLERATED_UNKNOWN_RESIZE: frozenset[str] = frozenset()", 'TOLERATED_UNKNOWN_RESIZE: frozenset[str] = frozenset({"public_ip"})')]),
    ("an update is skipped like a no-op", [('SKIP_ACTIONS = frozenset({"no-op", "read"})', 'SKIP_ACTIONS = frozenset({"no-op", "read", "update"})')]),
    ("a plan attribute name is echoed", [('    return attribute if _SAFE_NAME.fullmatch(attribute) else "<attribute>"', "    return attribute")]),
    ("a resize matcher error does not block", [('        return _resize(intent, plan)\n    except Exception:  # fail closed\n        return _verdict([Reason(MATCHER_ERROR, "the matcher failed on this input")])', "        return _resize(intent, plan)\n    except Exception:  # fail closed\n        return _verdict([])")]),
    ("a tagging matcher error does not block", [('        return _tagging(intent, plan)\n    except Exception:  # fail closed\n        return _verdict([Reason(MATCHER_ERROR, "the matcher failed on this input")])', "        return _tagging(intent, plan)\n    except Exception:  # fail closed\n        return _verdict([])")]),
    ("tagging: a removed tag is accepted", [("    if set(old) - set(new):", "    if False:")]),
    ("tagging: an extra tag is accepted", [("    if changed - set(approved):", "    if False:")]),
    ("tagging: a missing or wrong approved tag is accepted", [("        if new.get(key) != value:", "        if False:")]),
    ("tagging: tags already in place pass", [("    if all(old.get(key) == value for key, value in approved.items()):", "    if False:")]),
    ("tagging: tags_all may change beyond the approved tags", [("            if {key for key, value in new_all.items() if old_all.get(key) != value} - set(approved):", "            if False:")]),
    ("tagging: a tag may be removed from tags_all", [("            if set(old_all) - set(new_all):", "            if False:")]),
    ("tagging: tags known only after apply pass", [('    if unknown.get("tags"):', "    if False:")]),
    ("tagging: the resource is not matched by name", [('            name = (_dict(before.get("tags")) or {}).get(NAME_TAG) if wanted_type == INSTANCE else before.get("name")', "            name = item.resource")]),
    ("tagging: a bucket becomes taggable", [('TAGGABLE = {"ec2_instance": INSTANCE, "security_group": SECURITY_GROUP}', 'TAGGABLE = {"ec2_instance": INSTANCE, "security_group": SECURITY_GROUP, "s3_bucket": "aws_s3_bucket"}')]),
    ("the dispatcher sends a resize to the sg_port matcher", [("            return match_resize(intent, plan)\n        if isinstance(only, TaggingItem):", "            return match_sg_port(intent, plan, spec)\n        if isinstance(only, TaggingItem):")]),
    ("the dispatcher sends a tagging item to the sg_port matcher", [("            return match_tagging(intent, plan)\n    if one_at_a_time", "            return match_sg_port(intent, plan, spec)\n    if one_at_a_time")]),
    ("one_at_a_time is ignored", [("    if one_at_a_time and isinstance(intent, Intent) and len(intent.items) != 1:", "    if False:")]),
    ("an intent may carry several items to one matcher", [("    if len(intent.items) != 1 or not isinstance(intent.items[0], kind):", "    if not isinstance(intent.items[0], kind):")]),
    ("rule add takes several items", [('    blocked = _guard(intent, SgPortItem, "rule add")', "    blocked = None")]),
]

GUARD = [
    ("a request may create an instance", [('            if "create" in actions:\n                codes.append(PLAN_INSTANCE_CREATE)', '            if False:\n                codes.append(PLAN_INSTANCE_CREATE)')]),
    ("an instance type is not checked in a request", [("            if not instance_type_allowed(itype, settings.allowed_instance_types):\n                codes.append(PLAN_INSTANCE_TYPE_NOT_ALLOWED)", "            if False:\n                codes.append(PLAN_INSTANCE_TYPE_NOT_ALLOWED)")]),
    ("several new rules are accepted", [("    if rule_creates > 1:", "    if rule_creates > 99:")]),
    ("new rules are not counted", [('        if entry.get("type") == RULE and "create" in actions:', '        if entry.get("type") == RULE and False:')]),
    ("another type becomes allowed in a request", [("ALLOWED_TYPES = frozenset({SG, RULE, INSTANCE})", 'ALLOWED_TYPES = frozenset({SG, RULE, INSTANCE, "aws_s3_bucket"})')]),
    ("the baseline may hold any number of each resource", [("    if any(counts.get(kind, 0) != 1 for kind in EC2_BASELINE_ONE_OF):", "    if False:")]),
    ("the baseline may allow IMDSv1 or an unencrypted disk", [("            if not (imds_ok and disk_ok):", "            if False:")]),
    ("the baseline may attach any policy", [('        if kind == IAM_ATTACH and after.get("policy_arn") != SSM_CORE_POLICY:', "        if kind == IAM_ATTACH and False:")]),
    ("the baseline may trust any service", [('        if kind == IAM_ROLE and not _trust_is_ec2_only(after.get("assume_role_policy")):', "        if kind == IAM_ROLE and False:")]),
    ("the trust check accepts another service", [('            if principal["Service"] not in ("ec2.amazonaws.com", ["ec2.amazonaws.com"]):\n                return False', '            if False:\n                return False')]),
    ("the baseline resources need no teardown tag", [("        if kind in (SG, INSTANCE, IAM_ROLE, IAM_PROFILE) and not _tags_have_demo_tag(after.get(\"tags\")):", "        if False:")]),
    ("the baseline instance type is not checked", [('            if not instance_type_allowed(after.get("instance_type"), settings.allowed_instance_types):', "            if False:")]),
    ("the baseline accepts an update", [('        if actions != ["create"]:\n            codes.append(PLAN_BASELINE_NOT_CREATE)', '        if False:\n            codes.append(PLAN_BASELINE_NOT_CREATE)')]),
    ("the baseline accepts a destroy", [('        if not isinstance(actions, list) or any(a in ("delete", "replace") for a in actions):', "        if not isinstance(actions, list):")]),
    ("the baseline accepts any resource type", [("        if kind not in EC2_BASELINE_TYPES:", "        if False:")]),
    ("the baseline accepts a rule open to the world", [('        after = change.get("after") if isinstance(change.get("after"), dict) else {}\n        if _contains_open_world(after):', '        after = change.get("after") if isinstance(change.get("after"), dict) else {}\n        if False:')]),
    ("the baseline vpc is not checked", [('        if kind == SG and not vpc_allowed(after.get("vpc_id"), settings.allowed_vpc_ids):', "        if False:")]),
    ("the baseline problems are ignored", [("    problems = check(plan_json, settings)\n    if problems:\n        raise ApplyRefused(problems)", "    problems = []\n    if problems:\n        raise ApplyRefused(problems)")]),
    ("the EC2 baseline is authorised with the group-only checks", [("    return _authorize_baseline(ec2_baseline_problems, settings, workdir, plan_file, runner, kw)", "    return _authorize_baseline(baseline_problems, settings, workdir, plan_file, runner, kw)")]),
]

TARGET = [
    ("the default instance types grow", [('DEFAULT_ALLOWED_INSTANCE_TYPES = ("t3.micro", "t3.small")', 'DEFAULT_ALLOWED_INSTANCE_TYPES = ("t3.micro", "t3.small", "t3.large")')]),
    ("an unlisted instance type is allowed", [("bool(_INSTANCE_TYPE.match(instance_type)) and instance_type in set(allowed)", "bool(_INSTANCE_TYPE.match(instance_type))")]),
    ("a malformed instance type setting is accepted", [('        if not _INSTANCE_TYPE.match(entry):\n            raise TargetError(f"ALLOWED_INSTANCE_TYPES entry', '        if False:\n            raise TargetError(f"ALLOWED_INSTANCE_TYPES entry')]),
    ("the instance type setting is not read from the file", [('"ALLOWED_VPC", "ALLOWED_INSTANCE")', '"ALLOWED_VPC")')]),
]

APPLY = [
    ("the baseline apply needs no confirmation", [('    if apply and not confirmed:\n        raise ConfigError("refused: the baseline needs --i-confirm-sandbox")', '    if False:\n        raise ConfigError("refused: the baseline needs --i-confirm-sandbox")')]),
    ("the baseline apply ignores ALLOW_AWS_APPLY", [("    if apply and not settings.allow_apply:", "    if False:")]),
    ("request files stay in the baseline", [("        old.unlink()  # a baseline never contains a request", "        pass")]),
    ("a refused baseline plan goes on", [('    if problems:\n        say("baseline plan REFUSED: "', '    if False:\n        say("baseline plan REFUSED: "')]),
    ("the baseline applies without being asked", [('    if not apply:\n        say("PLAN ONLY', '    if False:\n        say("PLAN ONLY')]),
    ("the baseline vpc is not checked against the list", [('    require_allowed_vpc(settings, data.get("vpc_id"))', "    pass")]),
    ("the baseline instance type is not checked", [('    if not instance_type_allowed(data.get("instance_type", "t3.micro"), settings.allowed_instance_types):', "    if False:")]),
    ("the baseline tags are not checked", [('    if not isinstance(tags, dict) or tags.get("intentguard-demo") != "true":', "    if False:")]),
    ("the baseline file may hold any key", [("    if not isinstance(data, dict) or not set(data) <= EC2_BASELINE_KEYS:", "    if not isinstance(data, dict):")]),
    ("the teardown ignores the instance tag", [(' and _tag_map(item.get("Tags")).get(TAG_KEY) == TAG_VALUE and vpc_allowed(item.get("VpcId"), settings.allowed_vpc_ids)', ' and vpc_allowed(item.get("VpcId"), settings.allowed_vpc_ids)')]),
    ("the teardown ignores the instance vpc", [(' and vpc_allowed(item.get("VpcId"), settings.allowed_vpc_ids)\n            if not ok:', "\n            if not ok:")]),
    ("the teardown terminates in a dry run", [('            elif not apply:\n                say(f"DRY RUN: would terminate {iid}")', '            elif False:\n                say(f"DRY RUN: would terminate {iid}")')]),
    ("the teardown does not wait before deleting the group", [('        aws_cli(settings, ["ec2", "wait", "instance-terminated", "--instance-ids", *victims], runner=runner, **kw)', "        pass")]),
    ("the teardown deletes any instance profile", [('        if profile.get("Path") != IAM_PATH or not isinstance(name, str) or _tag_map((tags or {}).get("Tags")).get(TAG_KEY) != TAG_VALUE:', "        if False:")]),
    ("the teardown deletes any role", [('        if role.get("Path") != IAM_PATH or not isinstance(name, str) or _tag_map((tags or {}).get("Tags")).get(TAG_KEY) != TAG_VALUE:', "        if False:")]),
    ("the teardown deletes a role with an inline policy", [('            if (inline or {}).get("PolicyNames"):', "            if False:")]),
    ("the teardown skips the account check", [('    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})\n    done: list[str] = []', "    done: list[str] = []")]),
]

code = run("intentguard/matchers/ec2_stack.py", T, MATCHERS)
code |= run("intentguard/aws_guard.py", T, GUARD)
code |= run("intentguard/target.py", T, TARGET)
code |= run("portal/apply_aws.py", T, APPLY)
sys.exit(code)
