"""Mutation checks for the live-run preparation (2026-11-30): .gitignore, the single ec2-cleanup dry-run line, the baseline refusal messages, ec2-discover,
ec2-write-baseline, tools/prepare_demo_repo.py, data/last_ritm.txt and `e2e_live_pipeline next`. Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_prep.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

H = ["tests/unit/test_live_run_helpers.py"]
AWS_T = H + ["tests/unit/test_apply_aws_ec2.py", "tests/unit/test_apply_aws.py"]

IGNORE = [
    ("old_codebase is not ignored", [("old_codebase/\n", "")]),
    ("report is not ignored", [("report/\n", "")]),
    ("mzip is not ignored", [("mzip/\n", "")]),
    ("docs/mockups is not ignored", [("docs/mockups/\n", "")]),
    ("the setup summary is not ignored", [("docs/SERVICENOW_SETUP_SUMMARY.md\n", "")]),
    ("data is not ignored", [("data/\n", "")]),
    (".env is not ignored", [(".env\n.env.*\n", "")]),
    ("state files are not ignored", [("*.tfstate\n*.tfstate.*\n", "")]),
    (".terraform is not ignored", [(".terraform/\n", "")]),
    ("Zone.Identifier files are not ignored", [("*Zone.Identifier\n*:Zone.Identifier\n", "")]),
]

AWS = [
    ("the cleanup prints its dry-run sentence twice", [("    if not apply and final_note:", "    if not apply:")]),
    ("the placeholder VPC is accepted when allowed", [('    if data.get("vpc_id") == PLACEHOLDER_VPC:', "    if False:")]),
    ("the refusal does not name the file", [("the baseline file {baseline_file} was read and its vpc_id is not on ALLOWED_VPC_IDS", "the baseline was read and its vpc_id is not on ALLOWED_VPC_IDS")]),
    ("the placeholder refusal does not say what to do", [("replace it (python -m portal.apply_aws ec2-discover, then ec2-write-baseline; docs/LIVE_RUN.md step 3)", "replace it")]),
    ("discover skips the identity check", [('    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})\n    vpcs = aws_cli', "    vpcs = aws_cli")]),
    ("discover marks every VPC as allowed", [("allowed={vpc_allowed(vid, settings.allowed_vpc_ids)}", "allowed=True")]),
    ("discover lists every subnet under every VPC", [("for s in sorted(by_vpc.get(str(vid), []),", "for s in sorted([x for v in by_vpc.values() for x in v],")]),
    ("discover works for another target", [('    if settings.target != AWS:\n        raise ConfigError("ec2-discover', '    if False:\n        raise ConfigError("ec2-discover')]),
    ("write-baseline works for another target", [('    if settings.target != AWS:\n        raise ConfigError("ec2-write-baseline', '    if False:\n        raise ConfigError("ec2-write-baseline')]),
    ("write-baseline accepts malformed ids", [('    if not _VPC_ID.fullmatch(vpc_id or "") or not _SUBNET_ID.fullmatch(subnet_id or ""):', "    if False:")]),
    ("write-baseline overwrites silently", [("    if Path(target).exists() and not force:", "    if False:")]),
    ("write-baseline accepts a subnet of another VPC", [('    if len(found) != 1 or found[0].get("VpcId") != vpc_id:', "    if len(found) != 1:")]),
    ("write-baseline accepts an unknown subnet", [('    if len(found) != 1 or found[0].get("VpcId") != vpc_id:', '    if found and found[0].get("VpcId") != vpc_id:')]),
    ("write-baseline swaps the two ids", [('    data["vpc_id"], data["subnet_id"] = vpc_id, subnet_id', '    data["vpc_id"], data["subnet_id"] = subnet_id, vpc_id')]),
    ("write-baseline accepts a source with an unknown key", [('        raise ConfigError("the tracked baseline file has a key the stack does not take")', "        pass")]),
    ("write-baseline does not check the identity", [('    tr.caller_identity(settings, runner=runner, **{k: v for k, v in kw.items() if k in ("path", "home", "aws_binary")})\n    answer = aws_cli', "    answer = aws_cli")]),
    ("write-baseline does not print the VPC line for .env", [('    say(f"ALLOWED_VPC_IDS={vpc_id}")', "    pass")]),
    ("write-baseline does not print the file line for .env", [('    say(f"IG_EC2_BASELINE_FILE={Path(target).as_posix()}")', "    pass")]),
]

PREP = [
    ("an .env.local file is copied", [('or name.startswith(".env")', "or False")]),
    ("a state file is copied", [('SKIP_SUFFIXES = (".tfstate", ', "SKIP_SUFFIXES = (")]),
    ("a plan file is copied", [('".plan.bin", ', "")]),
    ("a secret tfvars file is copied", [('".tfvars.secret", ', "")]),
    ("the .terraform and .git folders are copied", [("if any(part in SKIP_DIRS for part in rel.parts) or path.is_dir() or skipped(path):", "if path.is_dir() or skipped(path):")]),
    ("a real VPC or subnet id is accepted", [("            if any(m.group(0) not in PLACEHOLDER_IDS for m in REAL_ID.finditer(line)):", "            if False:")]),
    ("an account number is accepted", [("            if ACCOUNT_ID.search(line):", "            if False:")]),
    ("the credential scan is not run", [("for path, line, kind in scan.scan_text(rel, text):", "for path, line, kind in []:")]),
    ("a baseline without the placeholders is accepted", [("        if not all(i in text for i in PLACEHOLDER_IDS):", "        if False:")]),
    ("an output folder inside the repository is accepted", [("    if out == repo_root or repo_root in out.parents:", "    if False:")]),
    ("an output folder inside infra-demo is accepted", [("    if source.resolve() in out.parents or out == source.resolve():", "    if False:")]),
    ("a non-empty output folder is accepted", [("    if out.exists() and any(out.iterdir()):", "    if False:")]),
    ("a refused copy is left behind", [("        shutil.rmtree(out)  # the copy was made by this tool a moment ago and is refused: do not leave it behind", "        pass")]),
    ("a bad repository name is accepted", [('    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", args.repo):', "    if False:")]),
    ("the printed push command carries a token slot", [('f"git remote add origin https://github.com/{repo}.git"', 'f"git remote add origin https://x-access-token:TOKEN@github.com/{repo}.git"')]),
    ("the branch protection text loses the status check", [('"Require the status check named exactly: intentguard/check (', '"Require the status check named exactly: ci (')]),
]

NEXT = [
    ("a rejected approval is not final", [('    if facts.approval == "rejected":', "    if False:")]),
    ("a missing baseline is not noticed", [("        if not baseline_ready:", "        if False:")]),
    ("a marked ticket may go on", [("    if rec.attack or rec.matches_form is not True:", "    if False:")]),
    ("the merge is not left to a person", [('return "a person on GitHub", f"review and merge', 'return "you", f"review and merge')]),
    ("the stored pull request state beats the live one", [('    if rec.pr_state == "open" and pr_state != "merged":', '    if rec.pr_state == "open":')]),
    ("the approval is not left to the approver", [('return "the approver", f"{PY}', 'return "you", f"{PY}')]),
    ("the sync step forgets the apply switch", [('f"export ALLOW_AWS_APPLY=true; {TOOL} sync', 'f"{TOOL} sync')]),
    ("a bad number in the file is used", [("    return text if re.fullmatch(RITM, text) else None", "    return text or None")]),
    ("the file beats the argument", [("        number = args.number or read_last_ritm()", "        number = read_last_ritm() or args.number")]),
    ("the error of a failed read is shown", [("from ServiceNow ({type(problem).__name__}):", "from ServiceNow ({problem}):")]),
    ("an unreadable pull request counts as merged", [('            pr_state = "unreadable"', '            pr_state = "merged"')]),
    ("a closed ticket goes on", [("    if rec is not None and rec.closed:", "    if False:")]),
]

LIVE = [
    ("the ticket number is not written", [('LAST_RITM.write_text(str(row["number"]) + "\\n", encoding="utf-8")', 'LAST_RITM.write_text("", encoding="utf-8")')]),
    ("more than the number is written", [('LAST_RITM.write_text(str(row["number"]) + "\\n", encoding="utf-8")', 'LAST_RITM.write_text(str(row["number"]) + " " + str(row.get("short_description")) + "\\n", encoding="utf-8")')]),
]

if __name__ == "__main__":
    codes = [
        run(".gitignore", H, IGNORE),
        run("portal/apply_aws.py", AWS_T, AWS),
        run("tools/prepare_demo_repo.py", H, PREP),
        run("tools/e2e_live_pipeline.py", H + ["tests/unit/test_e2e_live_pipeline.py"], NEXT),
        run("servicenow/live.py", H + ["tests/unit/test_live.py"], LIVE),
    ]
    sys.exit(1 if any(codes) else 0)
