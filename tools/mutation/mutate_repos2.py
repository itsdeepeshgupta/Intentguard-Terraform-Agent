"""Mutation checks for GITHUB_REPO / GITHUB_REPO2 (alias GITHUB_SOURCE_REPO) with URL forms, the backend's refusal of the working repository, and github-check
(2026-11-30). Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_repos2.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

SCM_T = ["tests/unit/test_github_two_repos.py", "tests/unit/test_repos_and_baseline_file.py", "tests/unit/test_scm_github.py"]
E2E_T = ["tests/unit/test_github_two_repos.py", "tests/unit/test_e2e_live_pipeline.py", "tests/unit/test_repos_and_baseline_file.py"]

SCM = [
    ("git@ addresses are not accepted", [('    if text.startswith("git@"):', "    if False:")]),
    ("a git@ address of another host is accepted", [(r're.fullmatch(r"git@github\.com:(.+)", text)', r're.fullmatch(r"git@[a-z.]+:(.+)", text)')]),
    ("URLs are not accepted", [('    elif "://" in text:', "    elif False:")]),
    ("http is accepted", [('parts.scheme.lower() != "https" or ', "")]),
    ("any host is accepted", [('parts.netloc.lower() != "github.com" or ', "")]),
    ("a user:token@ part or a port is accepted", [('parts.netloc.lower() != "github.com"', '(parts.hostname or "") != "github.com"')]),
    ("an empty query is accepted", [(' or "?" in text', "")]),
    ("a fragment is accepted", [(' or "#" in text', "")]),
    ("a trailing slash is not stripped", [('    if path.endswith("/"):\n        path = path[:-1]\n', "")]),
    ("a trailing .git is not stripped", [('    if path.endswith(".git"):\n        path = path[:-4]\n', "")]),
    ("the result is not checked as owner/name", [("    if not _REPO.fullmatch(path):\n        refuse()", "    if False:\n        refuse()")]),
    ("GITHUB_REPO is not normalised", [('    repo = normalise_repo(raw_repo, "GITHUB_REPO")', "    repo = raw_repo")]),
    ("GITHUB_REPO2 is not read", [('    second = normalise_repo(raw_second, "GITHUB_REPO2") if raw_second else ""', '    second = ""')]),
    ("the alias is not read", [('    alias = normalise_repo(raw_alias, "GITHUB_SOURCE_REPO") if raw_alias else ""', '    alias = ""')]),
    ("the alias is not used when GITHUB_REPO2 is empty", [("    second = second or alias", "    second = second")]),
    ("an alias that differs from GITHUB_REPO2 is accepted", [("    if second and alias and second.lower() != alias.lower():", "    if False:")]),
    ("the alias comparison is case-sensitive", [("second.lower() != alias.lower()", "second != alias")]),
    ("the same repository for both is accepted", [("    if second and second.lower() == repo.lower():", "    if False:")]),
    ("the same-repository comparison is case-sensitive", [("second.lower() == repo.lower()", "second == repo")]),
    ("a missing demo repository is not named", [('    if not raw_repo:\n        raise ScmError("GITHUB_REPO is not set (see .env.example)")', '    if False:\n        raise ScmError("GITHUB_REPO is not set (see .env.example)")')]),
    ("the working repository is not kept in the settings", [("return GithubSettings(repo=repo, token=token, source_repo=second)", 'return GithubSettings(repo=repo, token=token, source_repo="")')]),
    ("the refusal of the working repository does not name the variable", [("(GITHUB_REPO2) is never addressed", "(the other repository) is never addressed")]),
]

E2E = [
    ("github-check may read any path", [("        if not allowed:\n            raise ValueError", "        if False:\n            raise ValueError")]),
    ("github-check may read sub-paths of the working repository", [('(bool(s.source_repo) and path == f"/repos/{s.source_repo}")', '(bool(s.source_repo) and path.startswith(f"/repos/{s.source_repo}"))')]),
    ("github-check sends a POST", [('self._http.request("GET", path', 'self._http.request("POST", path')]),
    ("a public repository is not warned about", [("    elif private is False:", "    elif False:")]),
    ("an unreachable demo repository is only information", [('            return _line(out, "FAIL", f"{label} {repo} is reachable", note)', '            return _line(out, "INFO", f"{label} {repo} is reachable", note)')]),
    ("an unreachable working repository is a failure line", [('return _line(out, "INFO", f"{label} {repo} is not reachable with this token"', 'return _line(out, "FAIL", f"{label} {repo} is not reachable with this token"')]),
    ("a demo repository without push passes", [('ok &= _line(out, "OK" if push else "FAIL", f"{repo} push:', 'ok &= _line(out, "OK", f"{repo} push:')]),
    ("the working repository push line says nothing", [('"this token could write to the working repo; the portal refuses to"', '""')]),
    ("unknown permissions fail the demo repository", [('_line(out, "WARN" if demo else "INFO", f"{repo} push: unknown"', '_line(out, "FAIL" if demo else "INFO", f"{repo} push: unknown"')]),
    ("environments/sandbox is looked for on the wrong status", [("if found is not None and found.status_code == 200:", "if found is not None and found.status_code != 200:")]),
    ("the working project is never recognised", [("working.status_code == 200 else", "working.status_code == 999 else")]),
    ("the contents are looked up without a default branch", [("    if demo and branch:", "    if demo:")]),
    ("a missing default branch is not a failure", [('"OK" if branch else ("FAIL" if demo else "INFO")', '"OK" if branch else "INFO"')]),
    ("the token is printed", [('f"demo infra repository {settings.repo}: the only one the portal writes to")', 'f"demo infra repository {settings.repo} {settings.token}: the only one the portal writes to")')]),
    ("the working repository is not checked", [("    if settings.source_repo:\n        _check_repo(", "    if False:\n        _check_repo(")]),
    ("a missing working repository is an OK line", [('_line(out, "WARN", "GITHUB_REPO2 is not set"', '_line(out, "OK", "GITHUB_REPO2 is not set"')]),
    ("the same-repository failure is reported as a missing setting", [('same = "same repository" in str(problem)\n        return _line(out, "FAIL", "GITHUB_REPO and GITHUB_REPO2', 'same = False\n        return _line(out, "FAIL", "GITHUB_REPO and GITHUB_REPO2')]),
    ("preflight ignores the GitHub result", [("    ok &= github_check(env_file, out, client=github_http)", "    github_check(env_file, out, client=github_http)")]),
    ("the github-check command always succeeds", [("        return 0 if github_check(args.env_file, out, client=github_http) else 1", "        github_check(args.env_file, out, client=github_http)\n        return 0")]),
]

if __name__ == "__main__":
    codes = [run("portal/scm_github.py", SCM_T, SCM), run("tools/e2e_live_pipeline.py", E2E_T, E2E)]
    sys.exit(1 if any(codes) else 0)
