"""Mutation checks for tools/push_repos.py (2026-12-02): private-only targets, the demo-repository checks, dry run by default, the acceptance flag, the history limits,
a normal push only, the token only through the askpass helper, scrubbing. Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_push.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only: nothing is pushed anywhere.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

DEMO_FAIL = '    done = run(["git", *push_args(url_for(settings.repo))], folder, runner, env)\n    if done.returncode != 0:\n        out("push FAILED (scrubbed): " + scrub('
WORK_FAIL = '        done = run(["git", *push_args(url_for(repo))], repo_root, runner, ask.env())\n    if done.returncode != 0:\n        out("push FAILED (scrubbed): " + scrub('

M = [
    ("a public repository is accepted", [('    if not isinstance(data, dict) or data.get("private") is not True:', "    if not isinstance(data, dict):")]),
    ("an unreachable repository is accepted", [("    if answer.status_code != 200:\n        raise PushRefused(f\"{repo} is not reachable", "    if False:\n        raise PushRefused(f\"{repo} is not reachable")]),
    ("a repository with a listing error counts as empty", [("    elif root.status_code == 404 and not data.get(\"size\"):", "    elif root.status_code == 404:")]),
    ("the working project in the demo repository is accepted", [('    if "intentguard" in facts["names"]:', "    if False:")]),
    ("foreign files in the demo repository are accepted", [("    if foreign:", "    if False:")]),
    ("push-demo pushes without --apply", [("    if not apply:\n        for name in files:", "    if False:\n        for name in files:")]),
    ("push-working pushes without --apply", [('    if not apply:\n        out("DRY RUN: nothing was pushed. Add --apply --accept', '    if False:\n        out("DRY RUN: nothing was pushed. Add --apply --accept')]),
    ("push-working does not need the acceptance flag", [("    if not accept:\n        raise PushRefused", "    if False:\n        raise PushRefused")]),
    ("more findings than reviewed are accepted", [("ACCEPTED_FINDINGS = 39", "ACCEPTED_FINDINGS = 40")]),
    ("the findings limit is not applied", [("    if len(findings) > ACCEPTED_FINDINGS:", "    if len(findings) > 10_000:")]),
    ("a forbidden path in the history is accepted", [("    if paths:\n        raise PushRefused(\"a forbidden path", "    if False:\n        raise PushRefused(\"a forbidden path")]),
    ("another branch than main may be pushed", [('    if git(repo_root, runner, "rev-parse", "--abbrev-ref", "HEAD") != "main":', "    if False:")]),
    ("a diverged remote is accepted", [(' or run(["git", "merge-base", "--is-ancestor", facts["sha"], head], repo_root, runner).returncode != 0', "")]),
    ("the push is a force push", [('"refs/heads/main:refs/heads/main"]', '"+refs/heads/main:refs/heads/main"]')]),
    ("the credential helper is not disabled", [('return ["-c", "credential.helper=", "push", url,', 'return ["push", url,')]),  # credential-scan: allow (a git option name)
    ("the token is not given to git", [('"IG_PUSH_TOKEN": self._token,', '"IG_PUSH_TOKEN": "",')]),
    ("the askpass helper is left behind", [("                os.remove(path) if path == self.path else os.rmdir(path)", "                pass")]),
    ("the token is written into the helper file", [("            handle.write(ASKPASS)", "            handle.write(ASKPASS + self._token)")]),
    ("the token is not scrubbed", [("    for secret in (token, base64.b64encode", "    for secret in () and (token, base64.b64encode")]),
    ("a credential in a URL is not scrubbed", [('    return re.sub(r"(https?://)[^/\\s@]+@", r"\\1<hidden>@", out)', "    return out")]),
    ("the demo author is not neutral", [('f"user.email={IDENTITY[1]}"', '"user.email=someone@example.com"')]),
    ("a second push does not build on the remote history", [('            git(folder, runner, "update-ref", "refs/heads/main", "refs/remotes/origin/main")', "            pass")]),
    ("an unchanged demo is committed again", [('        if not git(folder, runner, "status", "--porcelain"):', "        if False:")]),
    ("a failed demo push is not scrubbed", [(DEMO_FAIL, DEMO_FAIL.replace("scrub(", "(lambda t, k: t)("))]),
    ("a failed working push is not scrubbed", [(WORK_FAIL, WORK_FAIL.replace("scrub(", "(lambda t, k: t)("))]),
    ("a push that did not arrive is a success", [('    return 0 if seen["sha"] == commit else 1', "    return 0")]),
    ("a missing working repository is not named", [("    if not settings.source_repo:\n        raise PushRefused(", "    if False:\n        raise PushRefused(")]),
    ("the read-only checks send a POST", [('self._http.request("GET", path', 'self._http.request("POST", path')]),
]

if __name__ == "__main__":
    sys.exit(run("tools/push_repos.py", ["tests/unit/test_push_repos.py"], M))
