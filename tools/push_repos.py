"""Push the two repositories, the ONLY way Claude Code may push (narrow permission granted by the user on 2026-12-02; see docs/WORKING_RULES.md rule 9).

    PYTHONPATH=. .venv/bin/python tools/push_repos.py push-demo     [--apply]
    PYTHONPATH=. .venv/bin/python tools/push_repos.py push-working  [--apply --accept-reviewed-history-findings]

Settings come from the existing loader (GITHUB_REPO = demo infra repository, GITHUB_REPO2 = working repository, ONE GITHUB_TOKEN), inside this process only.
The token reaches git ONLY through a temporary GIT_ASKPASS helper that reads it from the process environment: it is never in a URL, in argv, in .git/config,
in a file that survives the run or in any output (git's stderr is scrubbed). Nothing here ever forces a push: the push arguments are fixed and contain no
--force, no -f and no leading + in the refspec. Dry run unless --apply. Before any push, read-only GETs must show that the target is private (and, for the demo
repository, that its root holds no intentguard/ directory and is empty or holds only names this tool pushes). Tested on fakes only (a local bare repository
stands in for GitHub); **not yet run live** until the user runs or asks for it.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intentguard.config import ConfigError  # noqa: E402
from portal.scm_github import GithubSettings, load_github_settings  # noqa: E402
from tools import prepare_demo_repo as P  # noqa: E402
from tools import scan_history as H  # noqa: E402

API = "https://api.github.com"
ACCEPTED_FINDINGS = 39  # the credential-shaped findings the user reviewed in seven old test files and accepted for a PRIVATE repository
IDENTITY = ("intentguard-demo", "intentguard-demo@users.noreply.invalid")  # the demo repository gets a neutral author, never the user's address
TRAILER = "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
ASKPASS = '#!/bin/sh\ncase "$1" in\n  *sername*) printf \'%s\' "x-access-token" ;;\n  *) printf \'%s\' "$IG_PUSH_TOKEN" ;;\nesac\n'  # reads the token from the environment: none is written here


class PushRefused(Exception):
    """A precondition failed. The message is fixed text: never a token, header or credential URL."""


def scrub(text: str, token: str) -> str:
    """Remove the token, its basic-auth form and any user:password@ part of a URL from text before it is shown."""
    out = text or ""
    for secret in (token, base64.b64encode(f"x-access-token:{token}".encode()).decode()):
        if secret:
            out = out.replace(secret, "<hidden>")
    return re.sub(r"(https?://)[^/\s@]+@", r"\1<hidden>@", out)


class Askpass:
    """A temporary GIT_ASKPASS helper (mode 0700, in a private temp folder). It holds no token; it is deleted on exit, also after an error."""

    def __init__(self, token: str) -> None:
        self._token, self.dir, self.path = token, "", ""

    def __enter__(self) -> "Askpass":
        self.dir = tempfile.mkdtemp(prefix="ig-askpass-")
        os.chmod(self.dir, stat.S_IRWXU)
        self.path = os.path.join(self.dir, "askpass.sh")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(ASKPASS)
        os.chmod(self.path, stat.S_IRWXU)
        return self

    def env(self) -> dict[str, str]:
        return {**os.environ, "GIT_ASKPASS": self.path, "IG_PUSH_TOKEN": self._token, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}

    def __exit__(self, *exc) -> None:
        for path in (self.path, self.dir):
            try:
                os.remove(path) if path == self.path else os.rmdir(path)
            except OSError:
                pass


class Reader:
    """GET only, and only under /repos/<the one target repository>. The token goes in the Authorization header and nowhere else."""

    def __init__(self, settings: GithubSettings, repo: str, client: httpx.Client | None = None) -> None:
        self._token, self._repo = settings.token, repo
        self._http = client or httpx.Client(base_url=API, timeout=20.0)

    def get(self, suffix: str = ""):
        path = f"/repos/{self._repo}{suffix}"
        try:
            return self._http.request("GET", path, headers={"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        except httpx.HTTPError:
            raise PushRefused("GitHub did not answer a read-only request") from None


def inspect_target(reader: Reader, repo: str) -> dict:
    """Read-only facts about the target: private, default branch, root names, the sha of main. Refuses when the repository is not reachable or not private."""
    answer = reader.get()
    if answer.status_code != 200:
        raise PushRefused(f"{repo} is not reachable with this token (HTTP {answer.status_code})")
    data = answer.json() if answer.headers.get("content-type", "").startswith("application/json") else {}
    if not isinstance(data, dict) or data.get("private") is not True:
        raise PushRefused(f"{repo} is not private: make it private first")
    root = reader.get("/contents")
    if root.status_code == 200 and isinstance(root.json(), list):
        names = sorted(str(item.get("name")) for item in root.json() if isinstance(item, dict))
    elif root.status_code == 404 and not data.get("size"):
        names = []  # an empty repository answers 404 to a contents lookup
    else:
        raise PushRefused(f"the root of {repo} could not be read (HTTP {root.status_code})")
    branch = reader.get("/branches/main")
    sha = branch.json().get("commit", {}).get("sha") if branch.status_code == 200 and isinstance(branch.json(), dict) else None
    return {"names": names, "sha": sha}


def check_demo_target(facts: dict, prepared_top: set[str]) -> None:
    if "intentguard" in facts["names"]:
        raise PushRefused("this repository holds the working project (intentguard/ at its root), not the demo repository: GITHUB_REPO must name the demo repository")
    foreign = sorted(set(facts["names"]) - prepared_top)
    if foreign:
        raise PushRefused("the demo repository holds files this tool did not push: it must be empty or hold only the names this tool pushes")


def run(cmd: list[str], cwd: Path, runner: Callable, env: dict | None = None) -> subprocess.CompletedProcess:
    return runner(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=300, check=False)


def git(cwd: Path, runner: Callable, *args: str, env: dict | None = None, token: str = "") -> str:
    done = run(["git", *args], cwd, runner, env)
    if done.returncode != 0:
        raise PushRefused("git " + (args[0] if args else "") + " failed: " + scrub((done.stderr or "").strip()[-600:], token))
    return (done.stdout or "").strip()


def push_args(url: str) -> list[str]:
    """The only push command this tool runs: a normal push of main to a URL without credentials, never a force."""
    return ["-c", "credential.helper=", "push", url, "refs/heads/main:refs/heads/main"]  # credential-scan: allow (a git option name)


def https_url(repo: str) -> str:
    return f"https://github.com/{repo}.git"


def push_demo(env_file: str, *, apply: bool, out: Callable[[str], None] = print, client: httpx.Client | None = None, runner: Callable = subprocess.run,
              url_for: Callable[[str], str] = https_url, folder_root: Path | None = None, now: Callable[[], datetime] | None = None) -> int:
    settings = load_github_settings(env_file)  # refuses equal repositories, bad forms and a missing token
    facts = inspect_target(Reader(settings, settings.repo, client), settings.repo)
    stamp = (now or (lambda: datetime.now(timezone.utc)))().strftime("%Y%m%dT%H%M%SZ")
    folder = (folder_root or Path(tempfile.gettempdir())) / f"infra-demo-push-{stamp}"
    try:
        files = P.prepare(folder)
    except P.PrepareError as problem:
        raise PushRefused(f"the demo folder was refused: {problem}") from None
    check_demo_target(facts, {f.split("/")[0] for f in files})
    out(f"{settings.repo}: private, {'empty' if not facts['names'] else 'holds ' + str(len(facts['names'])) + ' root names pushed by this tool'}; prepared {len(files)} files in {folder}")
    if not apply:
        for name in files:
            out(f"  {name}")
        out("DRY RUN: nothing was pushed. Add --apply to push main (a normal push, never forced).")
        return 0
    with Askpass(settings.token) as ask:
        env = ask.env()
        git(folder, runner, "init", "-q", "-b", "main")
        if facts["sha"]:  # the remote has commits of ours: build on them so the push is a fast-forward
            git(folder, runner, "remote", "add", "origin", url_for(settings.repo))
            git(folder, runner, "-c", "credential.helper=", "fetch", "-q", "origin", "main", env=env, token=settings.token)  # credential-scan: allow (a git option name)
            git(folder, runner, "update-ref", "refs/heads/main", "refs/remotes/origin/main")
        git(folder, runner, "add", "-A")
        if not git(folder, runner, "status", "--porcelain"):
            out(f"nothing to push: {settings.repo} already holds exactly this content")
            return 0
        git(folder, runner, "-c", f"user.name={IDENTITY[0]}", "-c", f"user.email={IDENTITY[1]}", "commit", "-q", "-m", f"infra-demo: EC2 reference stack and request folder (synthetic)\n\n{TRAILER}")
        commit = git(folder, runner, "rev-parse", "HEAD")
        done = run(["git", *push_args(url_for(settings.repo))], folder, runner, env)
    if done.returncode != 0:
        out("push FAILED (scrubbed): " + scrub((done.stderr or "").strip()[-600:], settings.token))
        return 1
    return finish(settings, settings.repo, commit, client, out, files)


def finish(settings: GithubSettings, repo: str, commit: str, client, out, files: list[str] | None = None) -> int:
    seen = inspect_target(Reader(settings, repo, client), repo)
    out(f"pushed {commit[:12]} to {repo} (main now at {str(seen['sha'])[:12]})")
    for name in files or []:
        out(f"  {name}")
    return 0 if seen["sha"] == commit else 1


def push_working(env_file: str, *, apply: bool, accept: bool, out: Callable[[str], None] = print, client: httpx.Client | None = None, runner: Callable = subprocess.run,
                 url_for: Callable[[str], str] = https_url, repo_root: Path = ROOT, scan_fn: Callable | None = None) -> int:
    settings = load_github_settings(env_file)
    if not settings.source_repo:
        raise PushRefused("GITHUB_REPO2 (the working repository) is not set")
    repo = settings.source_repo
    facts = inspect_target(Reader(settings, repo, client), repo)
    if git(repo_root, runner, "rev-parse", "--abbrev-ref", "HEAD") != "main":
        raise PushRefused("the current branch is not main: only the local main is pushed")
    head = git(repo_root, runner, "rev-parse", "HEAD")
    if facts["sha"]:
        if run(["git", "cat-file", "-e", f"{facts['sha']}^{{commit}}"], repo_root, runner).returncode != 0 or run(["git", "merge-base", "--is-ancestor", facts["sha"], head], repo_root, runner).returncode != 0:
            raise PushRefused("the remote main has commits this repository does not have: a normal push would be rejected, and a force push is never done")
    findings, paths, count = (scan_fn or (lambda: H.scan_history(repo_root)))()
    out(f"history scan: {count} commit(s), {len(findings)} credential-shaped finding(s), {len(paths)} forbidden path(s) (accepted: at most {ACCEPTED_FINDINGS}, no forbidden path)")
    if paths:
        raise PushRefused("a forbidden path is in the history: not pushed")
    if len(findings) > ACCEPTED_FINDINGS:
        raise PushRefused(f"the history has more credential-shaped findings than the {ACCEPTED_FINDINGS} that were reviewed: not pushed")
    ahead = git(repo_root, runner, "rev-list", "--count", f"{facts['sha']}..{head}" if facts["sha"] else head)
    out(f"{repo}: private; local main {head[:12]} is {ahead} commit(s) ahead of the remote main")
    if not apply:
        out("DRY RUN: nothing was pushed. Add --apply --accept-reviewed-history-findings to push main (a normal push, never forced).")
        return 0
    if not accept:
        raise PushRefused("--apply needs --accept-reviewed-history-findings (you reviewed the history findings and accept them for a private repository)")
    with Askpass(settings.token) as ask:
        done = run(["git", *push_args(url_for(repo))], repo_root, runner, ask.env())
    if done.returncode != 0:
        out("push FAILED (scrubbed): " + scrub((done.stderr or "").strip()[-600:], settings.token))
        return 1
    return finish(settings, repo, head, client, out)


def main(argv: list[str] | None = None, *, out: Callable[[str], None] = print, **kw) -> int:
    parser = argparse.ArgumentParser(prog="python tools/push_repos.py")
    parser.add_argument("--env-file", default=".env")
    sub = parser.add_subparsers(dest="command", required=True)
    d = sub.add_parser("push-demo", help="prepare infra-demo into a new folder and push it to GITHUB_REPO (dry run unless --apply)")
    d.add_argument("--apply", action="store_true")
    w = sub.add_parser("push-working", help="push this repository's local main to GITHUB_REPO2 (dry run unless --apply)")
    w.add_argument("--apply", action="store_true")
    w.add_argument("--accept-reviewed-history-findings", action="store_true", dest="accept")
    args = parser.parse_args(argv)
    try:
        if args.command == "push-demo":
            return push_demo(args.env_file, apply=args.apply, out=out, **kw)
        return push_working(args.env_file, apply=args.apply, accept=args.accept, out=out, **kw)
    except (PushRefused, ConfigError) as problem:
        out(f"refused: {problem}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
