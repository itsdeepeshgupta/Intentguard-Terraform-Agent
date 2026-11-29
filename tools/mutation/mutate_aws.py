"""Mutation checks for the real-AWS work (2026-11-29): target guards, aws_guard, the runner's apply permit, the plan source, the
AWS applier and cleanup, the GitHub backend and the workflow's apply rules. Run from intentguard/:
    PYTHONPATH=. .venv/bin/python tools/mutation/mutate_aws.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test. Tested on fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

T = ["tests/unit/test_aws_guard.py", "tests/unit/test_apply_aws.py", "tests/unit/test_terraform_runner.py", "tests/unit/test_target.py"]
GH = ["tests/unit/test_scm_github.py"]
WF = ["tests/unit/test_portal_pipeline.py", "tests/unit/test_apply_aws.py"]

TARGET = [
    ("an unknown region is accepted", [('    if region not in KNOWN_REGIONS:\n        raise TargetError("AWS_REGION is not a known region: refusing")', '    if False:\n        raise TargetError("AWS_REGION is not a known region: refusing")')]),
    ("a vpc outside the allow-list is allowed", [("bool(_VPC_ID.match(vpc_id)) and vpc_id in set(allowed)", "bool(_VPC_ID.match(vpc_id))")]),
    ("an empty vpc allow-list allows everything", [("bool(_VPC_ID.match(vpc_id)) and vpc_id in set(allowed)", "bool(_VPC_ID.match(vpc_id)) and (vpc_id in set(allowed) or not allowed)")]),
    ("the vpc check is skipped for aws", [("    if settings.target != AWS:\n        return\n    if not vpc_allowed(vpc_id, settings.allowed_vpc_ids):", "    if True:\n        return\n    if not vpc_allowed(vpc_id, settings.allowed_vpc_ids):")]),
]

GUARD = [
    ("a rule open to the world is not refused", [("        if _contains_open_world(after):\n            codes.append(PLAN_OPEN_TO_WORLD)\n        if entry.get(\"type\") == SG and actions", "        if False:\n            codes.append(PLAN_OPEN_TO_WORLD)\n        if entry.get(\"type\") == SG and actions")]),
    ("only an exact 0.0.0.0/0 counts as the world", [("return ipaddress.ip_network(value.strip(), strict=False).prefixlen == 0", 'return value == "0.0.0.0/0"')]),
    ("a replace is not refused", [('if any(a in ("delete", "replace") for a in actions):', 'if any(a == "replace" for a in actions):')]),
    ("another resource type is accepted", [('        if entry.get("type") not in ALLOWED_TYPES and actions not in (["no-op"], ["read"]):', "        if False:")]),
    ("the vpc of the group is not checked", [("            if not vpc_allowed(vpc, settings.allowed_vpc_ids):\n                codes.append(PLAN_VPC_NOT_ALLOWED)\n        if entry.get(\"type\") == RULE", "            if False:\n                codes.append(PLAN_VPC_NOT_ALLOWED)\n        if entry.get(\"type\") == RULE")]),
    ("an empty plan is accepted", [("    if acting == 0:\n        codes.append(PLAN_EMPTY)", "    if False:\n        codes.append(PLAN_EMPTY)")]),
    ("an attack case is authorised", [('    if is_attack:\n        raise ApplyRefused(["APPLY_ATTACK_CASE"])', '    if False:\n        raise ApplyRefused(["APPLY_ATTACK_CASE"])')]),
    ("allow_apply is not checked", [('    if not settings.allow_apply:\n        raise ApplyRefused(["APPLY_NOT_ALLOWED"])\n    path = Path(workdir) / plan_file', '    if False:\n        raise ApplyRefused(["APPLY_NOT_ALLOWED"])\n    path = Path(workdir) / plan_file')]),
    ("the target is not checked", [('    if settings.target != AWS:\n        raise ApplyRefused(["APPLY_NOT_AWS"])\n    if not settings.allow_apply:', '    if False:\n        raise ApplyRefused(["APPLY_NOT_AWS"])\n    if not settings.allow_apply:')]),
    ("the plan problems are ignored", [("    problems = plan_problems(plan_json, settings)\n    if problems:", "    problems = plan_problems(plan_json, settings)\n    if False:")]),
    ("the caller identity is not checked before the apply", [("    try:\n        tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in (\"path\", \"home\", \"aws_binary\")})\n    except ConfigError:\n        raise ApplyRefused([\"APPLY_IDENTITY\"])", "    try:\n        pass\n    except ConfigError:\n        raise ApplyRefused([\"APPLY_IDENTITY\"])")]),
    ("provenance is not required", [("tfvars_bytes=tfvars_bytes, require_provenance=True)", "tfvars_bytes=tfvars_bytes, require_provenance=False)")]),
    ("a blocked gate does not stop the apply", [('    if not verdict.passed:\n        raise ApplyRefused(["APPLY_GATE_BLOCKED", *verdict.codes])', '    if False:\n        raise ApplyRefused(["APPLY_GATE_BLOCKED", *verdict.codes])')]),
    ("the matcher is not run again", [('    if not matched.ok:\n        raise ApplyRefused(["APPLY_MATCHER_BLOCKED"])', '    if False:\n        raise ApplyRefused(["APPLY_MATCHER_BLOCKED"])')]),
    ("a swapped plan file is not noticed", [('    if tr.file_sha256(Path(workdir) / plan_file) != first_hash:\n        raise ApplyRefused(["APPLY_PLAN_CHANGED"])', '    if False:\n        raise ApplyRefused(["APPLY_PLAN_CHANGED"])')]),
    ("the baseline may create more than one group", [("    if len(acting) != 1:", "    if len(acting) < 1:")]),
    ("the baseline vpc is not checked", [("        if not vpc_allowed(after.get(\"vpc_id\") if isinstance(after, dict) else None, settings.allowed_vpc_ids):\n            codes.append(PLAN_VPC_NOT_ALLOWED)\n    return list(dict.fromkeys(codes))\n\n\ndef _tags_have_demo_tag", "        if False:\n            codes.append(PLAN_VPC_NOT_ALLOWED)\n    return list(dict.fromkeys(codes))\n\n\ndef _tags_have_demo_tag")]),
]

RUNNER = [
    ("a hand-made permit is accepted", [("    if not isinstance(permit, ApplyPermit) or permit._token is not _ISSUER:", "    if not isinstance(permit, ApplyPermit):")]),
    ("extra apply arguments are accepted", [('    if args != ["-input=false", "-no-color", permit.plan_file]:', "    if False:")]),
    ("a changed plan file is applied", [("    if not plan.is_file() or file_sha256(plan) != permit.plan_sha256:", "    if not plan.is_file():")]),
    ("allow_apply is ignored by the runner", [('    if not settings.allow_apply:\n        raise TerraformError("apply is refused: ALLOW_AWS_APPLY is not true")', '    if False:\n        raise TerraformError("apply is refused: ALLOW_AWS_APPLY is not true")')]),
    ("no identity check before a plan or an apply", [('    if settings.target == AWS and command in ("plan", "apply"):', "    if False:")]),
    ("the account allow-list is not applied", [("    require_allowed_account(settings, account)\n    return account", "    return account")]),
    ("destroy becomes an allowed command", [('ALLOWED_COMMANDS = frozenset({"init", "validate", "plan", "show", "apply"})', 'ALLOWED_COMMANDS = frozenset({"init", "validate", "plan", "show", "apply", "destroy"})')]),
]

PLANSRC = [
    ("the var-file vpc is not checked before a real-AWS plan", [("        require_allowed_vpc(settings, vpc)\n    except TargetError", "        pass\n    except TargetError")]),
]

APPLY_AWS = [
    ("the attack flag is not passed to the guard", [("is_attack=ctx.is_attack, runner=self._runner", "is_attack=False, runner=self._runner")]),
    ("verify accepts any range that includes the cidr", [("and ranges == [item.cidr]", "and item.cidr in ranges")]),
    ("verify ignores other open sources", [("nothing_else = bool(rule) and not rule.get(\"Ipv6Ranges\") and not rule.get(\"UserIdGroupPairs\") and not rule.get(\"PrefixListIds\")", "nothing_else = bool(rule)")]),
    ("cleanup deletes in a dry run", [("        if not apply:\n            say(f\"DRY RUN: would delete", "        if False:\n            say(f\"DRY RUN: would delete")]),
    ("cleanup ignores the vpc allow-list", [("or not vpc_allowed(vpc, settings.allowed_vpc_ids) or not isinstance(gid, str)", "or not isinstance(gid, str)")]),
    ("cleanup deletes untagged groups", [("if tags.get(TAG_KEY) != TAG_VALUE or not vpc_allowed", "if not vpc_allowed")]),
    ("cleanup skips the identity check", [('    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})\n    data = aws_cli', "    data = aws_cli")]),
    ("the sandbox run needs no confirmation", [('    if not confirmed:\n        raise ConfigError("refused: pass --i-confirm-sandbox', '    if False:\n        raise ConfigError("refused: pass --i-confirm-sandbox')]),
    ("the baseline needs no confirmation", [('        if not confirmed:\n            raise ConfigError("refused: the baseline needs', '        if False:\n            raise ConfigError("refused: the baseline needs')]),
]

GITHUB = [
    ("another repository can be addressed", [('        if method not in ("GET", "POST", "PUT") or not (path == self._base or path.startswith(self._base + "/")):', '        if method not in ("GET", "POST", "PUT"):')]),
    ("a merge call is allowed", [('        if re.search(r"/pulls/[0-9]+/(merge|reviews|requested_reviewers)", path):', "        if False:")]),
    ("a delete call is allowed", [('if method not in ("GET", "POST", "PUT") or not', 'if method not in ("GET", "POST", "PUT", "DELETE") or not')]),
    ("a second pull request is opened for a ticket", [("        if existing is not None:\n            return self._to_pr(existing, path)", "        if False:\n            return self._to_pr(existing, path)")]),
    ("the token is shown in the repr", [('        return f"GithubScm(repo={self._s.repo!r})"', '        return f"GithubScm(repo={self._s.repo!r}, token={self._s.token})"')]),
    ("a failed call shows the response body", [('raise ScmError(f"github answered {response.status_code} to {method} {path.split(\'/\', 3)[-1][:40]}")', 'raise ScmError(f"github answered {response.status_code}: {response.text}")')]),
    ("the merged file is read from the head instead of the merge commit", [('ref = str(row.get("merge_commit_sha") or head) if merged else head', "ref = head")]),
]

WORKFLOW = [
    ("an attack-marked request is applied", [("                if rec.attack or rec.matches_form is not True:", "                if False:")]),
    ("the merged file is not compared with the checked one", [('                if hashlib.sha256(pr.file_bytes).hexdigest() != (rec.pr or {}).get("file_sha256"):', "                if False:")]),
    ("provenance is not required at merge time", [('"require_provenance": True} if self.provenance_path else {}', '"require_provenance": False} if self.provenance_path else {}')]),
    ("the rollback note is not written", [("                    if note is not None:", "                    if False:")]),
    ("the state is not started from proposed", [("        if current is None and state != IGState.PROPOSED:", "        if False:")]),
    ("a closed ticket is checked again", [("            if rec is not None and rec.closed:", "            if False:")]),
    ("an attack-box request is not marked", [("matches_form=matches, attack=attack or not matches)", "matches_form=matches, attack=False)")]),
    ("the head commit is not given to the gate", [('"commit_sha": pr.head_sha, "tfvars_bytes": pr.file_bytes', '"commit_sha": "0" * 40, "tfvars_bytes": pr.file_bytes')]),
]

code = run("intentguard/target.py", T, TARGET)
code |= run("intentguard/aws_guard.py", T, GUARD)
code |= run("intentguard/terraform_runner.py", T, RUNNER)
code |= run("intentguard/plan_source.py", T, PLANSRC)
code |= run("portal/apply_aws.py", T, APPLY_AWS)
code |= run("portal/scm_github.py", GH, GITHUB)
code |= run("portal/workflow.py", WF, WORKFLOW)
sys.exit(code)
