"""tools/push_repos.py on fakes only: a fake GitHub read API (MockTransport) and a LOCAL BARE git repository standing in for each remote. Nothing here contacts
GitHub, and nothing here pushes anywhere but a temporary folder."""

import os
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from intentguard.config import ConfigError
from tests.creds import make_token
from tests.unit.fake_github_api import DEMO, GOOD, WORKING, FakeRepoApi
from tools import push_repos as R

TOKEN = make_token()
NOW = lambda: datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)  # noqa: E731
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def sh(cwd, *args):
    return subprocess.run([*GIT, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def env_file(tmp_path, **values):
    values = {"GITHUB_TOKEN": TOKEN, "GITHUB_REPO": DEMO, "GITHUB_REPO2": WORKING, **values}
    path = tmp_path / "gh.env"
    path.write_text("\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n", encoding="utf-8")
    return str(path)


class World:
    """A fake GitHub API, a bare repository per remote, and a recording runner that keeps every command it was asked to run."""

    def __init__(self, tmp_path, api=None, fail_push=None):
        self.tmp, self.fail_push = tmp_path, fail_push
        self.api = api or FakeRepoApi({DEMO: dict(GOOD), WORKING: dict(GOOD)}, files=set())
        self.bare = {}
        for name, repo in (("demo", DEMO), ("working", WORKING)):
            path = tmp_path / f"{name}.git"
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], check=True)
            self.bare[repo] = path
        self.calls: list[tuple[list[str], dict]] = []

    def url_for(self, repo):
        return f"file://{self.bare[repo]}"

    def runner(self, cmd, **kw):
        self.calls.append((list(cmd), dict(kw.get("env") or {})))
        if "push" in cmd and self.fail_push:
            return subprocess.CompletedProcess(cmd, 1, "", self.fail_push)
        done = subprocess.run(cmd, **kw)
        if "push" in cmd and done.returncode == 0:
            for repo, path in self.bare.items():
                head = subprocess.run(["git", "rev-parse", "refs/heads/main"], cwd=path, capture_output=True, text=True).stdout.strip()
                if head:
                    self.api.repos[repo.lower()]["branch_sha"] = head
        return done

    def pushes(self):
        return [(c, e) for c, e in self.calls if "push" in c]

    def client(self):
        return self.api.client()


def demo(world, tmp_path, apply, **kw):
    lines = []
    code = R.main(["--env-file", env_file(tmp_path), "push-demo", *(["--apply"] if apply else [])], out=lines.append, client=world.client(), runner=world.runner, url_for=world.url_for,
                  folder_root=tmp_path / "folders", now=NOW, **kw)  # fmt: skip
    return code, lines


@pytest.fixture
def folders(tmp_path):
    (tmp_path / "folders").mkdir()
    return tmp_path / "folders"


# ----- pure helpers -----


def test_scrub_removes_the_token_its_basic_auth_form_and_a_credential_in_a_url():
    import base64

    basic = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    text = f"fatal: {TOKEN} and Basic {basic} at https://x-access-token:{TOKEN}@github.com/o/n.git and https://user:pw@host/x"
    cleaned = R.scrub(text, TOKEN)
    assert TOKEN not in cleaned and basic not in cleaned and "pw@" not in cleaned and "https://<hidden>@github.com/o/n.git" in cleaned


def test_the_askpass_helper_holds_no_token_is_private_and_is_removed_even_after_an_error():
    with pytest.raises(RuntimeError):
        with R.Askpass(TOKEN) as ask:
            body = Path(ask.path).read_text(encoding="utf-8")
            mode = stat.S_IMODE(os.stat(ask.path).st_mode)
            folder = ask.dir
            raise RuntimeError("boom")
    assert TOKEN not in body and "IG_PUSH_TOKEN" in body and mode == 0o700 and not os.path.exists(ask.path) and not os.path.exists(folder)
    reply = subprocess.run([ask.path if os.path.exists(ask.path) else "/bin/true"], capture_output=True)  # the helper is gone: nothing can read the token later
    assert TOKEN.encode() not in reply.stdout


def test_the_helper_answers_with_the_token_only_from_the_environment():
    with R.Askpass(TOKEN) as ask:
        user = subprocess.run([ask.path, "Username for 'https://github.com': "], capture_output=True, text=True, env=ask.env()).stdout
        password = subprocess.run([ask.path, "Password for 'https://x@github.com': "], capture_output=True, text=True, env=ask.env()).stdout
        none = subprocess.run([ask.path, "Password: "], capture_output=True, text=True, env={"PATH": os.environ["PATH"]}).stdout  # credential-scan: allow (a prompt text)
    assert user == "x-access-token" and password == TOKEN and none == ""


def test_the_push_command_is_fixed_and_never_forces_or_carries_a_credential():
    args = R.push_args(R.https_url("o/n"))
    assert args == ["-c", "credential.helper=", "push", "https://github.com/o/n.git", "refs/heads/main:refs/heads/main"]  # credential-scan: allow (a git option name)
    assert not any(a in ("--force", "-f", "--force-with-lease", "--mirror", "--all", "--tags") or a.startswith(("+", "--force")) for a in args)


# ----- push-demo -----


def test_a_dry_run_prepares_and_checks_but_pushes_and_commits_nothing(tmp_path, folders):
    world = World(tmp_path)
    code, lines = demo(world, tmp_path, apply=False)
    text = "\n".join(lines)
    assert code == 0 and "DRY RUN" in text and "environments/sandbox/main.tf" in text and TOKEN not in text
    assert world.pushes() == [] and not any(c[:2] == ["git", "init"] for c, _ in world.calls) and world.api.methods == {"GET"}
    (folder,) = list(folders.iterdir())
    assert folder.name == "infra-demo-push-20261202T100000Z" and not (folder / ".git").exists()


def test_apply_pushes_a_fresh_commit_by_a_neutral_author_with_nothing_sensitive_anywhere(tmp_path, folders):
    world = World(tmp_path)
    code, lines = demo(world, tmp_path, apply=True)
    text = "\n".join(lines)
    bare = world.bare[DEMO]
    assert code == 0 and "pushed " in text and TOKEN not in text
    assert sh(bare, "log", "-1", "--format=%an <%ae>", "main") == "intentguard-demo <intentguard-demo@users.noreply.invalid>"
    assert "Co-Authored-By: Claude Sonnet 5.5" in sh(bare, "log", "-1", "--format=%B", "main") and sh(bare, "rev-list", "--count", "main") == "1"
    files = sh(bare, "ls-tree", "-r", "--name-only", "main").split("\n")
    assert "environments/sandbox/main.tf" in files and not any(f.startswith((".env", ".git/")) or f.endswith(".tfstate") for f in files)
    (folder,) = list(folders.iterdir())
    config = (folder / ".git" / "config").read_text(encoding="utf-8")
    assert TOKEN not in config and "@" not in config.replace("file://", "")


def test_the_token_reaches_git_only_through_the_environment_of_the_network_commands(tmp_path, folders):
    world = World(tmp_path)
    demo(world, tmp_path, apply=True)
    for cmd, env in world.calls:
        assert not any(TOKEN in part for part in cmd)  # never in argv
        assert not any(("@" in part and "://" in part) for part in cmd)  # never a credential URL
    (cmd, env), = world.pushes()
    assert env.get("IG_PUSH_TOKEN") == TOKEN and env.get("GIT_ASKPASS", "").endswith("askpass.sh") and env.get("GIT_TERMINAL_PROMPT") == "0"
    assert all("IG_PUSH_TOKEN" not in e for c, e in world.calls if "push" not in c and "fetch" not in c)
    assert not os.path.exists(env["GIT_ASKPASS"])  # the helper was removed
    assert not any(a in ("--force", "-f") or a.startswith("+") for a in cmd)


def test_a_public_or_unreachable_target_is_refused_before_anything_is_prepared(tmp_path, folders):
    for repos, status, why in (({DEMO: {**GOOD, "private": False}, WORKING: GOOD}, {}, "not private"), ({DEMO: GOOD, WORKING: GOOD}, {DEMO: 403}, "(HTTP 403)"), ({WORKING: GOOD}, {}, "(HTTP 404)")):
        world = World(tmp_path, FakeRepoApi(repos, files=set(), status=status))
        code, lines = demo(world, tmp_path, apply=True)
        assert code == 2 and lines[0].startswith("refused:") and why in lines[0] and world.pushes() == [] and not list(folders.iterdir()) and TOKEN not in "\n".join(lines)


def test_a_demo_target_that_holds_the_working_project_is_refused_with_the_fixed_hint(tmp_path, folders):
    world = World(tmp_path, FakeRepoApi({DEMO: GOOD, WORKING: GOOD}, files={(DEMO, "intentguard/pyproject.toml"), (DEMO, "README.md")}))
    code, lines = demo(world, tmp_path, apply=True)
    assert code == 2 and "holds the working project (intentguard/ at its root)" in lines[0] and world.pushes() == []


def test_a_demo_target_with_files_this_tool_does_not_push_is_refused(tmp_path, folders):
    world = World(tmp_path, FakeRepoApi({DEMO: GOOD, WORKING: GOOD}, files={(DEMO, "environments/x.tf"), (DEMO, "LICENSE")}))
    code, lines = demo(world, tmp_path, apply=True)
    assert code == 2 and "did not push" in lines[0] and world.pushes() == []


def test_a_second_push_builds_on_the_remote_history_so_it_is_a_fast_forward(tmp_path, folders, monkeypatch):
    world = World(tmp_path)
    assert demo(world, tmp_path, apply=True)[0] == 0
    first = sh(world.bare[DEMO], "rev-parse", "main")
    world.api.files = {(DEMO.lower(), "README.md"), (DEMO.lower(), "environments/sandbox/main.tf")}  # what the first push left: names the tool pushes
    lines = []
    args = dict(out=lines.append, client=world.client(), runner=world.runner, url_for=world.url_for, folder_root=folders, now=lambda: datetime(2026, 12, 2, 11, 0, 0, tzinfo=timezone.utc))
    assert R.main(["--env-file", env_file(tmp_path), "push-demo", "--apply"], **args) == 0 and "nothing to push" in lines[-1]  # the same content: nothing to commit
    real = R.P.prepare
    monkeypatch.setattr(R.P, "prepare", lambda out, **kw: (lambda files: (Path(out, "NOTES.md").write_text("changed\n", encoding="utf-8"), files + ["NOTES.md"])[1])(real(out, **kw)))
    args["now"] = lambda: datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
    code = R.main(["--env-file", env_file(tmp_path), "push-demo", "--apply"], **args)
    assert code == 0, lines
    assert sh(world.bare[DEMO], "rev-list", "--count", "main") == "2" and sh(world.bare[DEMO], "rev-parse", "main~1") == first


def test_an_empty_remote_is_fine_and_a_repository_with_only_a_readme_is_too(tmp_path, folders):
    world = World(tmp_path, FakeRepoApi({DEMO: GOOD, WORKING: GOOD}, files={(DEMO, "README.md")}))
    assert demo(world, tmp_path, apply=False)[0] == 0


def test_the_same_repository_for_both_settings_is_refused_by_the_loader(tmp_path, folders):
    world = World(tmp_path)
    lines = []
    code = R.main(["--env-file", env_file(tmp_path, GITHUB_REPO2=DEMO.upper()), "push-demo", "--apply"], out=lines.append, client=world.client(), runner=world.runner)
    assert code == 2 and "same repository" in lines[0] and world.api.requests == [] and world.pushes() == []


def test_a_failed_push_reports_the_scrubbed_error_once_and_does_not_retry(tmp_path, folders):
    err = f"fatal: Authentication failed for https://x-access-token:{TOKEN}@github.com/{DEMO}.git/ token {TOKEN}"
    world = World(tmp_path, fail_push=err)
    code, lines = demo(world, tmp_path, apply=True)
    text = "\n".join(lines)
    assert code == 1 and "push FAILED (scrubbed)" in text and TOKEN not in text and len(world.pushes()) == 1


def test_a_push_that_did_not_reach_the_remote_is_reported_as_a_failure(tmp_path, folders):
    world = World(tmp_path)
    original = world.runner

    def lying(cmd, **kw):
        done = original(cmd, **kw)
        if "push" in cmd:
            world.api.repos[DEMO.lower()]["branch_sha"] = "0" * 40  # GitHub says main is somewhere else
        return done

    lines = []
    code = R.main(["--env-file", env_file(tmp_path), "push-demo", "--apply"], out=lines.append, client=world.client(), runner=lying, url_for=world.url_for, folder_root=folders, now=NOW)
    assert code == 1


# ----- push-working -----


@pytest.fixture
def work(tmp_path):
    repo = tmp_path / "work"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    sh(repo, "add", "-A")
    sh(repo, "commit", "-q", "-m", "one")
    (repo / "a.txt").write_text("two\n", encoding="utf-8")
    sh(repo, "commit", "-q", "-am", "two")
    return repo


def working(world, tmp_path, work, *flags, scan=None):
    lines = []
    code = R.main(["--env-file", env_file(tmp_path), "push-working", *flags], out=lines.append, client=world.client(), runner=world.runner, url_for=world.url_for, repo_root=work,
                  scan_fn=scan or (lambda: ([], [], 2)))  # fmt: skip
    return code, lines


def findings(n):
    return [("abcdef0123", "tests/x.py", i + 1, "named-literal") for i in range(n)]


def test_working_dry_run_shows_the_scan_and_the_ahead_count_and_pushes_nothing(tmp_path, work):
    world = World(tmp_path)
    code, lines = working(world, tmp_path, work, scan=lambda: (findings(39), [], 53))
    text = "\n".join(lines)
    assert code == 0 and "53 commit(s), 39 credential-shaped finding(s), 0 forbidden path(s)" in text and "2 commit(s) ahead" in text and "DRY RUN" in text
    assert world.pushes() == [] and TOKEN not in text


def test_working_apply_needs_the_acceptance_flag(tmp_path, work):
    world = World(tmp_path)
    code, lines = working(world, tmp_path, work, "--apply")
    assert code == 2 and "--accept-reviewed-history-findings" in lines[-1] and world.pushes() == []


def test_working_apply_pushes_only_main_as_a_normal_push_and_saves_no_remote(tmp_path, work):
    world = World(tmp_path)
    sh(work, "branch", "other")
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings", scan=lambda: (findings(39), [], 53))
    head = sh(work, "rev-parse", "HEAD")
    assert code == 0 and sh(world.bare[WORKING], "rev-parse", "main") == head and f"pushed {head[:12]}" in "\n".join(lines)
    assert sh(world.bare[WORKING], "for-each-ref", "--format=%(refname)") == "refs/heads/main"  # no other branch, no tag
    assert sh(work, "remote") == "" and TOKEN not in (work / ".git" / "config").read_text(encoding="utf-8")
    (cmd, env), = world.pushes()
    assert cmd[-2:] == [world.url_for(WORKING), "refs/heads/main:refs/heads/main"] and not any(a in ("--force", "-f") or a.startswith("+") for a in cmd) and TOKEN not in " ".join(cmd)
    assert env.get("IG_PUSH_TOKEN") == TOKEN and not os.path.exists(env["GIT_ASKPASS"])


def test_working_refuses_when_the_findings_rise_above_the_reviewed_number_or_a_forbidden_path_appears(tmp_path, work):
    world = World(tmp_path)
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings", scan=lambda: (findings(40), [], 54))
    assert code == 2 and "more credential-shaped findings than the 39" in lines[-1] and world.pushes() == []
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings", scan=lambda: ([], [("abc", "data/x.db")], 54))
    assert code == 2 and "forbidden path" in lines[-1] and world.pushes() == []
    code, _ = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings", scan=lambda: (findings(0), [], 2))
    assert code == 0  # fewer findings than reviewed is fine


def test_working_refuses_any_branch_but_main(tmp_path, work):
    world = World(tmp_path)
    sh(work, "checkout", "-q", "-b", "feature")
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 2 and "not main" in lines[-1] and world.pushes() == []


def test_working_refuses_a_remote_that_has_commits_this_repository_lacks_and_never_forces(tmp_path, work):
    world = World(tmp_path)
    world.api.repos[WORKING.lower()]["branch_sha"] = "1" * 40  # unknown here
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 2 and "force push is never done" in lines[-1] and world.pushes() == []
    other = tmp_path / "other"
    subprocess.run(["git", "init", "-q", "-b", "main", str(other)], check=True)
    (other / "z").write_text("z", encoding="utf-8")
    sh(other, "add", "-A")
    sh(other, "commit", "-q", "-m", "z")
    sub = sh(other, "rev-parse", "HEAD")
    sh(work, "fetch", "-q", str(other), "main")  # the commit exists locally but is not an ancestor of main
    world.api.repos[WORKING.lower()]["branch_sha"] = sub
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 2 and "force push is never done" in lines[-1] and world.pushes() == []


def test_working_fast_forwards_from_a_remote_that_is_an_ancestor(tmp_path, work):
    world = World(tmp_path)
    first = sh(work, "rev-parse", "HEAD~1")
    sh(work, "push", "-q", str(world.bare[WORKING]), f"{first}:refs/heads/main")
    world.api.repos[WORKING.lower()]["branch_sha"] = first
    code, lines = working(world, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 0 and "1 commit(s) ahead" in "\n".join(lines) and sh(world.bare[WORKING], "rev-parse", "main") == sh(work, "rev-parse", "HEAD")


def test_working_refuses_a_public_target_a_missing_second_repository_and_a_failed_push_is_scrubbed(tmp_path, work):
    public = World(tmp_path, FakeRepoApi({DEMO: GOOD, WORKING: {**GOOD, "private": False}}, files=set()))
    code, lines = working(public, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 2 and "not private" in lines[-1] and public.pushes() == []
    lines = []
    assert R.main(["--env-file", env_file(tmp_path, GITHUB_REPO2=None), "push-working"], out=lines.append, client=public.client(), runner=public.runner, repo_root=work) == 2 and "GITHUB_REPO2" in lines[0]
    failing = World(tmp_path, fail_push=f"remote: https://x:{TOKEN}@github.com/o/n denied {TOKEN}")
    code, lines = working(failing, tmp_path, work, "--apply", "--accept-reviewed-history-findings")
    assert code == 1 and TOKEN not in "\n".join(lines) and len(failing.pushes()) == 1


def test_the_tool_has_no_force_and_no_remote_command_in_its_source():
    source = Path(R.__file__).read_text(encoding="utf-8")
    for word in ('"--force"', '"-f"', "force-with-lease", '"remote", "set-url"', '"remote", "remove"', '"config"', "--mirror"):
        assert word not in source, word
    assert ConfigError


def test_a_repository_that_is_not_empty_but_cannot_list_its_root_is_refused(tmp_path, folders):
    world = World(tmp_path, FakeRepoApi({DEMO: {**GOOD, "size": 5}, WORKING: GOOD}, files=set()))  # size > 0 and a 404 listing: not an empty repository
    code, lines = demo(world, tmp_path, apply=True)
    assert code == 2 and "could not be read" in lines[0] and world.pushes() == []
