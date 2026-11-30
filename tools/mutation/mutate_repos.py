"""Mutation checks for the history scanner, the two-repository settings, the preflight lines and the baseline file precedence (2026-11-30). Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_repos.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

PFX = 'FORBIDDEN_PREFIXES = ("old_codebase/", "report/", "mzip/", "docs/mockups/", "data/")'
NAME = 'FORBIDDEN_NAME = re.compile(r"(^|/)(\\.env(\\.(?!example$)[^/]*)?|[^/]*\\.tfstate(\\.[^/]*)?|[^/]*\\.(db|sqlite|sqlite3))$")'

HIST = [
    ("a binary file is read", [('            if b"\\0" in raw[:8000]:\n                continue  # binary', "            if False:\n                continue  # binary")]),
    ("the size limit is not applied", [("if (blob, path) in seen_blob_path or size > MAX_BYTES:", "if (blob, path) in seen_blob_path:")]),
    ("the size limit is too small", [("MAX_BYTES = 1_000_000", "MAX_BYTES = 100_000")]),
    ("only HEAD is scanned, not every ref", [('"rev-list", "--all", "--reverse"', '"rev-list", "HEAD", "--reverse"')]),
    ("only the newest commit is scanned", [("    for commit in all_commits:", "    for commit in all_commits[-1:]:")]),
    ("a finding is reported at the newest commit, not the oldest", [('"rev-list", "--all", "--reverse"', '"rev-list", "--all"')]),
    ("the same blob is reported again in every commit", [("if (blob, path) in seen_blob_path or size > MAX_BYTES:", "if size > MAX_BYTES:")]),
    ("old_codebase is not a forbidden path", [(PFX, 'FORBIDDEN_PREFIXES = ("report/", "mzip/", "docs/mockups/", "data/")')]),
    ("report is not a forbidden path", [(PFX, 'FORBIDDEN_PREFIXES = ("old_codebase/", "mzip/", "docs/mockups/", "data/")')]),
    ("mzip is not a forbidden path", [(PFX, 'FORBIDDEN_PREFIXES = ("old_codebase/", "report/", "docs/mockups/", "data/")')]),
    ("docs/mockups is not a forbidden path", [(PFX, 'FORBIDDEN_PREFIXES = ("old_codebase/", "report/", "mzip/", "data/")')]),
    ("data is not a forbidden path", [(PFX, 'FORBIDDEN_PREFIXES = ("old_codebase/", "report/", "mzip/", "docs/mockups/")')]),
    (".env example becomes forbidden", [("(?!example$)", "")]),
    (".env is not forbidden", [(NAME, 'FORBIDDEN_NAME = re.compile(r"(^|/)(\\.envx|[^/]*\\.tfstate(\\.[^/]*)?|[^/]*\\.(db|sqlite|sqlite3))$")')]),
    ("state files are not forbidden", [(NAME, 'FORBIDDEN_NAME = re.compile(r"(^|/)(\\.env(\\.(?!example$)[^/]*)?|[^/]*\\.tfstatex|[^/]*\\.(db|sqlite|sqlite3))$")')]),
    ("databases are not forbidden", [(NAME, 'FORBIDDEN_NAME = re.compile(r"(^|/)(\\.env(\\.(?!example$)[^/]*)?|[^/]*\\.tfstate(\\.[^/]*)?|[^/]*\\.dbx)$")')]),
    ("a forbidden path alone exits zero", [("    return 1 if findings or paths else 0", "    return 1 if findings else 0")]),
    ("a credential finding alone exits zero", [("    return 1 if findings or paths else 0", "    return 1 if paths else 0")]),
]

SCM = [
    ("the same repository for both is compared case-sensitively", [("source.lower() == repo.lower()", "source == repo")]),
    ("the same repository for both is accepted", [("    if source and source.lower() == repo.lower():", "    if False:")]),
    ("a malformed source repository is accepted", [("    if source and not _REPO.fullmatch(source):", "    if False:")]),
    ("a malformed demo repository is accepted", [("    if not _REPO.fullmatch(repo):", "    if False:")]),
    ("a missing demo repository is not named", [('    if not repo:\n        raise ScmError("GITHUB_REPO is not set (see .env.example)")', "    if False:\n        raise ScmError(\"GITHUB_REPO is not set (see .env.example)\")")]),
    ("an owner of dots is accepted", [(r"(?!\.+/)", "")]),
    ("a name of dots is accepted", [(r"(?!\.+$)", "")]),
    ("the source repository is not kept", [("return GithubSettings(repo=repo, token=token, source_repo=source)", 'return GithubSettings(repo=repo, token=token, source_repo="")')]),
    ("the working repository may be addressed", [("        if source and (path.lower() == f\"/repos/{source}\".lower() or path.lower().startswith(f\"/repos/{source}/\".lower())):", "        if False:")]),
    ("the working repository check is case-sensitive", [("path.lower() == f\"/repos/{source}\".lower() or path.lower().startswith(f\"/repos/{source}/\".lower())", "path == f\"/repos/{source}\" or path.startswith(f\"/repos/{source}/\")")]),
    ("the working repository message echoes it", [('"refused: the working repository (GITHUB_SOURCE_REPO) is never addressed by the portal"', 'f"refused: {source} is never addressed by the portal"')]),
]

PRE = [
    ("no warning when the apply switch is true", [("    if target.allow_apply:", "    if False:")]),
    ("the apply warning is another sentence", [("set it to false in .env except for the baseline apply and sync", "be careful")]),
    ("the apply warning is a failure line", [('_line(out, "WARN", "ALLOW_AWS_APPLY is true', '_line(out, "FAIL", "ALLOW_AWS_APPLY is true')]),
    ("a missing repository setting does not fail the preflight", [("    ok &= _github_config(env_file, out)", "    _github_config(env_file, out)")]),
    ("the same-repository failure is reported as a missing setting", [('same = "same repository" in str(problem)', "same = False")]),
    ("a missing source repository is an OK line", [('_line(out, "WARN", "GITHUB_SOURCE_REPO is not set"', '_line(out, "OK", "GITHUB_SOURCE_REPO is not set"')]),
    ("the demo repository name is printed", [('"(the demo infra repository: the only one the portal writes to)")', 'f"({settings.repo})")')]),
    ("the working repository name is printed", [('"(the working repository: never written to by the portal)")', 'f"({settings.source_repo})")')]),
]

BASE = [
    ("the argument is ignored", [('    if arg:\n        return Path(arg), "--baseline-file"', '    if False:\n        return Path(arg), "--baseline-file"')]),
    ("the environment setting is ignored", [("    if value:\n        return Path(value)", "    if False:\n        return Path(value)")]),
    (".env is not read for the baseline file", [('value = _Values(env_file, prefixes=("IG_",)).get("IG_EC2_BASELINE_FILE")', 'value = _Values(None, prefixes=("IG_",)).get("IG_EC2_BASELINE_FILE")')]),
    ("ec2-baseline does not say which file it read", [('            print(f"baseline file: {baseline_path} (from {came_from})")  # the path only, never an id', "            pass")]),
    ("ec2-baseline reads the tracked file regardless", [("apply=args.apply, confirmed=args.confirmed, runner=runner, workroot=workroot)", "apply=args.apply, confirmed=args.confirmed, runner=runner, workroot=workroot) if False else ec2_baseline(settings, baseline_file=EC2_BASELINE_FILE, apply=args.apply, confirmed=args.confirmed, runner=runner, workroot=workroot)")]),
    ("the file named in the environment is replaced by the default when missing", [('    value = _Values(env_file, prefixes=("IG_",)).get("IG_EC2_BASELINE_FILE")\n    if value:', '    value = _Values(env_file, prefixes=("IG_",)).get("IG_EC2_BASELINE_FILE")\n    if value and Path(value).is_file():')]),
]

if __name__ == "__main__":
    codes = [
        run("tools/scan_history.py", ["tests/unit/test_scan_history.py"], HIST),
        run("portal/scm_github.py", ["tests/unit/test_repos_and_baseline_file.py", "tests/unit/test_scm_github.py"], SCM),
        run("tools/e2e_live_pipeline.py", ["tests/unit/test_repos_and_baseline_file.py", "tests/unit/test_e2e_live_pipeline.py"], PRE),
        run("portal/apply_aws.py", ["tests/unit/test_repos_and_baseline_file.py"], BASE),
    ]
    sys.exit(1 if any(codes) else 0)
