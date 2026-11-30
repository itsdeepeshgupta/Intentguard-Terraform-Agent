"""GITHUB_REPO (demo infra repo, the only write target), GITHUB_REPO2 (working repo, never written; alias GITHUB_SOURCE_REPO) and one token: URL forms, refusals,
the backend's refusal to address the working repo, and `github-check` (GET only). Fakes only: a fake GitHub (MockTransport), temporary .env files. Nothing here
contacts GitHub."""

import inspect
import json

import httpx
import pytest

from intentguard.config import ConfigError
from portal.scm_github import GithubScm, GithubSettings, ScmError, load_github_settings, normalise_repo
from tests.creds import make_token
from tests.unit.fake_github_api import DEMO, GOOD, WORKING, FakeRepoApi
from tests.unit.test_apply_aws import aws_env
from tests.unit.test_scm_github import FakeGitHub
from tools import e2e_live_pipeline as E

TOKEN = make_token()


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("GITHUB_TOKEN", "GITHUB_REPO", "GITHUB_REPO2", "GITHUB_SOURCE_REPO"):
        monkeypatch.delenv(name, raising=False)


def env_file(tmp_path, **values):
    path = tmp_path / "gh.env"
    path.write_text("\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n", encoding="utf-8")
    return path


# ----- normalising -----

ACCEPTED = ["Owner/Repo-1", "https://github.com/Owner/Repo-1", "https://github.com/Owner/Repo-1.git", "https://github.com/Owner/Repo-1/", "https://github.com/Owner/Repo-1.git/",
            "git@github.com:Owner/Repo-1.git", "git@github.com:Owner/Repo-1", "Owner/Repo-1.git", "Owner/Repo-1/", "  https://github.com/Owner/Repo-1  ", "https://GitHub.com/Owner/Repo-1",
            "HTTPS://github.com/Owner/Repo-1"]  # fmt: skip


@pytest.mark.parametrize("value", ACCEPTED)
def test_every_accepted_form_normalises_to_the_same_owner_slash_name(value):
    assert normalise_repo(value, "GITHUB_REPO") == "Owner/Repo-1"


REFUSED = ["", "   ", "owner", "owner/name/more", "o n/x", "http://github.com/o/n", "https://gitlab.com/o/n", "https://github.com.evil.com/o/n", "https://evil.com/github.com/o/n",
           "https://user:pw@github.com/o/n", "https://user@github.com/o/n", "https://github.com:443/o/n", "https://github.com/o/n?x=1", "https://github.com/o/n?", "https://github.com/o/n#frag",
           "https://github.com/o/n/extra", "https://github.com/o/n/pull/1", "https://github.com/o", "https://github.com/", "https://github.com", "https://github.com//o/n",
           "git@gitlab.com:o/n.git", "git@github.com:o/n/extra", "git@github.com:o", "ssh://git@github.com/o/n", "ftp://github.com/o/n", "file:///etc/passwd",
           "../x", "./x", "o/..", "o/.", "https://github.com/../n", "https://github.com/o/..", "https://github.com/./n", "..", "git@github.com:../n"]  # fmt: skip


@pytest.mark.parametrize("value", REFUSED)
def test_every_other_form_is_refused_with_a_message_that_names_the_variable_and_not_the_value(value):
    with pytest.raises(ScmError) as caught:
        normalise_repo(value, "GITHUB_REPO2")
    # the message is the same fixed sentence for every refused value: nothing of the value can be in it
    assert str(caught.value) == "GITHUB_REPO2 must be owner/name or https://github.com/owner/name (a trailing .git or / is fine; git@github.com:owner/name.git too)"


def test_a_token_in_the_url_is_refused_and_never_echoed():
    for url in (f"https://x-access-token:{TOKEN}@github.com/o/n.git", f"https://{TOKEN}@github.com/o/n"):
        with pytest.raises(ScmError) as caught:
            normalise_repo(url, "GITHUB_REPO")
        assert TOKEN not in str(caught.value) and TOKEN not in repr(caught.value)


# ----- the loader -----


def load(tmp_path, **values):
    values.setdefault("GITHUB_TOKEN", TOKEN)
    return load_github_settings(env_file(tmp_path, **values))


@pytest.mark.parametrize("value", ACCEPTED)
def test_the_loader_normalises_both_repositories_and_the_alias(tmp_path, value):
    one = load(tmp_path, GITHUB_REPO=value, GITHUB_REPO2="https://github.com/me/Working.git")
    assert (one.repo, one.source_repo) == ("Owner/Repo-1", "me/Working")
    alias = load(tmp_path, GITHUB_REPO=DEMO, GITHUB_SOURCE_REPO=value)
    assert alias.source_repo == "Owner/Repo-1"


def test_the_working_repository_is_optional_and_the_token_is_not_in_a_repr_or_str(tmp_path):
    s = load(tmp_path, GITHUB_REPO=DEMO)
    assert s.source_repo == "" and TOKEN not in repr(s) and TOKEN not in str(s)


def test_repo2_and_its_alias_may_both_be_set_when_they_agree_and_are_refused_when_they_differ(tmp_path):
    ok = load(tmp_path, GITHUB_REPO=DEMO, GITHUB_REPO2=WORKING, GITHUB_SOURCE_REPO=f"https://github.com/{WORKING.upper()}.git")
    assert ok.source_repo == WORKING
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, GITHUB_REPO=DEMO, GITHUB_REPO2=WORKING, GITHUB_SOURCE_REPO="demo-owner/another-repo")
    text = str(caught.value)
    assert "GITHUB_REPO2" in text and "GITHUB_SOURCE_REPO" in text and "differ" in text and "another-repo" not in text and "working-repo" not in text


@pytest.mark.parametrize("second", [DEMO, DEMO.upper(), f"https://github.com/{DEMO}", f"https://github.com/{DEMO}.git/", f"git@github.com:{DEMO.title()}.git"])
@pytest.mark.parametrize("variable", ["GITHUB_REPO2", "GITHUB_SOURCE_REPO"])
def test_the_same_repository_in_any_form_is_refused_naming_both_variables(tmp_path, second, variable):
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, GITHUB_REPO=f"https://github.com/{DEMO}", **{variable: second})
    text = str(caught.value)
    assert "GITHUB_REPO2" in text and "GITHUB_REPO " in text and "same repository" in text and "infra-demo" not in text and "demo-owner" not in text


@pytest.mark.parametrize("variable", ["GITHUB_REPO", "GITHUB_REPO2", "GITHUB_SOURCE_REPO"])
@pytest.mark.parametrize("bad", ["https://evil.com/o/n", "../x", "o/n/extra", "https://user:secret-pw@github.com/o/n"])
def test_a_refused_form_in_the_environment_names_only_the_variable(tmp_path, variable, bad):
    values = {"GITHUB_REPO": DEMO, variable: bad}
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, **values)
    text = str(caught.value)
    assert text.startswith(variable) and "secret-pw" not in text and "evil.com" not in text and TOKEN not in text


def test_the_process_environment_is_read_too(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setenv("GITHUB_REPO", f"https://github.com/{DEMO}.git")
    monkeypatch.setenv("GITHUB_REPO2", f"git@github.com:{WORKING}.git")
    s = load_github_settings(tmp_path / "missing.env")
    assert (s.repo, s.source_repo, s.token) == (DEMO, WORKING, TOKEN)


# ----- the backend -----


def scm_for(source=WORKING, repo=DEMO):
    gh = FakeGitHub(repo=repo)
    return GithubScm(GithubSettings(repo, TOKEN, source), "vpc-0aaaaaaaaaaaaaaaa", client=gh.client()), gh


@pytest.mark.parametrize("method", ["GET", "POST", "PUT"])
@pytest.mark.parametrize("suffix", ["", "/pulls", "/contents/x", "/statuses/" + "a" * 40, "/git/refs"])
@pytest.mark.parametrize("case", [str, str.upper, str.lower, str.title])
def test_every_request_to_the_working_repository_is_refused_before_sending_with_its_own_message(method, suffix, case):
    scm, gh = scm_for()
    with pytest.raises(ScmError) as caught:
        scm._call(method, f"/repos/{case(WORKING)}{suffix}")
    assert "working repository" in str(caught.value) and "GITHUB_REPO2" in str(caught.value) and gh.requests == []


def test_only_the_demo_repository_is_addressed_and_the_other_refusals_stay():
    scm, gh = scm_for()
    scm._call("GET", scm._base)
    assert gh.requests and all(path.startswith(f"/repos/{DEMO}") for _, path, _ in gh.requests)
    for bad in (f"/repos/{DEMO}/pulls/1/merge", f"/repos/{DEMO}/pulls/1/reviews", f"/repos/{DEMO}/pulls/1/requested_reviewers"):
        with pytest.raises(ScmError, match="human merges"):
            scm._call("PUT", bad)
    for method in ("DELETE", "PATCH"):
        with pytest.raises(ScmError):
            scm._call(method, scm._base)
    with pytest.raises(ScmError, match="only this repository"):
        scm._call("GET", "/repos/someone-else/x")
    assert not hasattr(scm, "merge") and not hasattr(scm, "approve") and not hasattr(scm, "delete")


def test_the_token_is_never_in_an_error_a_repr_a_path_or_a_body():
    scm, gh = scm_for()
    gh.fail_status = 403  # the fake answers with a body that holds the token: it must never be echoed
    with pytest.raises(ScmError) as caught:
        scm._call("GET", scm._base)
    with pytest.raises(ScmError) as refused:
        scm._call("GET", f"/repos/{WORKING}")
    for text in (str(caught.value), repr(caught.value), str(refused.value), repr(scm), repr(scm._s), str(scm._s)):
        assert TOKEN not in text
    assert all(TOKEN not in path and TOKEN not in json.dumps(body) for _, path, body in gh.requests)
    assert all(h["authorization"] == f"Bearer {TOKEN}" for h in gh.headers)  # the one place it goes


# ----- github-check -----


def check(tmp_path, api, **env):
    values = {"GITHUB_TOKEN": TOKEN, "GITHUB_REPO": DEMO, **env}
    path = env_file(tmp_path, **values)
    lines = []
    ok = E.github_check(str(path), lines.append, client=api.client())
    return ok, lines


def status_of(lines, needle):
    return next((line.split()[0] for line in lines if needle in line), None)


def test_a_good_setup_is_all_ok_prints_names_never_the_token_and_sends_only_get(tmp_path):
    api = FakeRepoApi({DEMO: GOOD, WORKING: GOOD})
    ok, lines = check(tmp_path, api, GITHUB_REPO2=WORKING)
    text = "\n".join(lines)
    assert ok and not any(line.startswith("FAIL") for line in lines)
    assert f"GITHUB_REPO {DEMO} is reachable" in text and f"{DEMO} is private" in text and f"{DEMO} default branch: main" in text and f"{DEMO} push: yes" in text
    assert "demo repo holds environments/sandbox" in text and f"GITHUB_REPO2 {WORKING} is reachable" in text
    assert f"INFO  {WORKING} push: yes: this token could write to the working repo; the portal refuses to" in lines
    assert TOKEN not in text and "Bearer" not in text and "authorization" not in text.lower()
    assert api.methods == {"GET"} and all(h["authorization"] == f"Bearer {TOKEN}" for _, _, _, h in api.requests)


def test_the_working_repository_gets_exactly_one_read_and_the_demo_repository_only_its_own_paths(tmp_path):
    api = FakeRepoApi({DEMO: GOOD, WORKING: GOOD})
    check(tmp_path, api, GITHUB_REPO2=WORKING)
    paths = [path for _, path, _, _ in api.requests]
    assert paths.count(f"/repos/{WORKING}") == 1 and not any(p.startswith(f"/repos/{WORKING}/") for p in paths)
    assert all(p == f"/repos/{WORKING}" or p.startswith(f"/repos/{DEMO}") for p in paths)
    assert f"/repos/{DEMO}/contents/environments/sandbox/main.tf" in paths


def test_a_public_repository_is_a_warning_for_both(tmp_path):
    public = {**GOOD, "private": False}
    ok, lines = check(tmp_path, FakeRepoApi({DEMO: public, WORKING: public}), GITHUB_REPO2=WORKING)
    assert ok and f"WARN  {DEMO} is PUBLIC: make it private before the portal writes anything to it" in lines and f"WARN  {WORKING} is PUBLIC: make it private" in lines


def test_an_unreachable_demo_repository_fails_and_an_unreachable_working_repository_is_only_information(tmp_path):
    ok, lines = check(tmp_path, FakeRepoApi({WORKING: GOOD}), GITHUB_REPO2=WORKING)
    assert not ok and status_of(lines, f"GITHUB_REPO {DEMO} is reachable") == "FAIL" and "HTTP 404" in "\n".join(lines)
    ok, lines = check(tmp_path, FakeRepoApi({DEMO: GOOD}), GITHUB_REPO2=WORKING)
    assert ok and status_of(lines, f"{WORKING} is not reachable with this token") == "INFO" and "the portal never needs the working repository" in "\n".join(lines)


def test_an_error_status_prints_the_code_and_never_the_body(tmp_path):
    ok, lines = check(tmp_path, FakeRepoApi(status={DEMO: 403}))
    assert not ok and "HTTP 403" in "\n".join(lines) and "do not print this" not in "\n".join(lines)


def test_a_network_failure_fails_the_demo_check_without_detail(tmp_path):
    def down(request):
        raise httpx.ConnectError("secret detail")

    lines = []
    path = env_file(tmp_path, GITHUB_TOKEN=TOKEN, GITHUB_REPO=DEMO)
    assert E.github_check(str(path), lines.append, client=httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(down))) is False
    assert any(line.startswith("FAIL") and "did not answer" in line for line in lines) and "secret detail" not in "\n".join(lines)


def test_push_permission_is_checked_for_the_demo_repository_and_only_reported_for_the_working_one(tmp_path):
    no_push = {**GOOD, "permissions": {"push": False, "pull": True}}
    ok, lines = check(tmp_path, FakeRepoApi({DEMO: no_push, WORKING: no_push}), GITHUB_REPO2=WORKING)
    assert not ok and status_of(lines, f"{DEMO} push: no") == "FAIL" and f"INFO  {WORKING} push: no" in lines
    missing = {k: v for k, v in GOOD.items() if k != "permissions"}
    ok, lines = check(tmp_path, FakeRepoApi({DEMO: missing, WORKING: missing}), GITHUB_REPO2=WORKING)
    assert ok and status_of(lines, f"{DEMO} push: unknown") == "WARN" and status_of(lines, f"{WORKING} push: unknown") == "INFO"


def test_a_demo_repository_that_holds_the_working_project_fails_with_a_fixed_hint(tmp_path):
    api = FakeRepoApi({DEMO: GOOD}, files={(DEMO, "intentguard/pyproject.toml"), (DEMO, "README.md")})
    ok, lines = check(tmp_path, api)
    text = "\n".join(lines)
    assert not ok and status_of(lines, "demo repo holds environments/sandbox") == "FAIL" and "holds the working project (intentguard/ at its root)" in text and "prepare_demo_repo.py" in text
    ok, lines = check(tmp_path, FakeRepoApi({DEMO: GOOD}, files=set()))
    assert not ok and "push the output of tools/prepare_demo_repo.py as the root of this repository" in "\n".join(lines)


def test_a_missing_default_branch_fails_and_skips_the_contents_lookup(tmp_path):
    api = FakeRepoApi({DEMO: {"private": True, "permissions": {"push": True}}})
    ok, lines = check(tmp_path, api)
    assert not ok and not any("/contents/" in path for _, path, _, _ in api.requests)


@pytest.mark.parametrize("values,needle", [
    ({"GITHUB_TOKEN": None}, "GITHUB_TOKEN"), ({"GITHUB_REPO": None}, "GITHUB_REPO is not set"), ({"GITHUB_REPO2": DEMO.upper()}, "name different repositories"),
    ({"GITHUB_REPO2": f"https://github.com/{DEMO}.git"}, "name different repositories"), ({"GITHUB_REPO": "https://evil.com/o/n"}, "GITHUB_REPO must be owner/name"),
])  # fmt: skip
def test_a_bad_setting_fails_before_any_request_is_made(tmp_path, values, needle):
    api = FakeRepoApi()
    env = {"GITHUB_TOKEN": TOKEN, "GITHUB_REPO": DEMO, **values}
    lines = []
    assert E.github_check(str(env_file(tmp_path, **env)), lines.append, client=api.client()) is False
    assert api.requests == [] and needle in "\n".join(lines) and TOKEN not in "\n".join(lines) and "evil.com" not in "\n".join(lines)


def test_the_reader_refuses_any_path_outside_the_two_repositories_and_any_subpath_of_the_working_one():
    api = FakeRepoApi()
    reader = E._GetOnly(GithubSettings(DEMO, TOKEN, WORKING), api.client())
    for path in ("/repos/someone-else/x", f"/repos/{WORKING}/contents/x", f"/repos/{WORKING}/pulls", "/user", "/repos/", f"/repos/{DEMO}-evil/x"):
        with pytest.raises(ValueError):
            reader.get(path)
    assert api.requests == []
    assert reader.get(f"/repos/{DEMO}").status_code == 200 and reader.get(f"/repos/{WORKING}").status_code == 404


def test_the_check_has_no_way_to_send_anything_but_get():
    source = "".join(inspect.getsource(part) for part in (E._GetOnly, E._check_repo, E.github_check))
    for word in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"', ".post(", ".put(", ".patch(", ".delete("):
        assert word not in source, word
    assert source.count('"GET"') == 1


def test_the_command_runs_without_building_the_workflow_and_returns_the_result(tmp_path):
    def build(env_file):
        raise AssertionError("github-check must not build the workflow")

    env = aws_env(tmp_path, GITHUB_REPO=f"https://github.com/{DEMO}.git", GITHUB_REPO2=WORKING, GITHUB_TOKEN=TOKEN)
    lines = []
    assert E.main(["--env-file", env, "github-check"], build=build, out=lines.append, github_http=FakeRepoApi({DEMO: GOOD, WORKING: GOOD}).client()) == 0
    lines = []
    assert E.main(["--env-file", env, "github-check"], build=build, out=lines.append, github_http=FakeRepoApi({WORKING: GOOD}).client()) == 1
    assert TOKEN not in "\n".join(lines)


def test_preflight_uses_the_same_checks_and_keeps_the_apply_warning(tmp_path):
    from tests.unit.test_e2e_live_pipeline import fake_ollama, preflight_wf

    wf, fake = preflight_wf(tmp_path)
    lines = []
    api = FakeRepoApi({DEMO: GOOD, WORKING: GOOD})
    env = aws_env(tmp_path, GITHUB_REPO2=WORKING, GITHUB_TOKEN=TOKEN, ALLOW_AWS_APPLY="true")
    code = E.main(["--env-file", env, "preflight"], build=lambda f: wf, out=lines.append, http=fake_ollama(["qwen2.5:3b"]), runner=fake, github_http=api.client())
    text = "\n".join(lines)
    assert code == 0 and "demo repo holds environments/sandbox" in text and f"GITHUB_REPO2 {WORKING} is reachable" in text
    assert "WARN  ALLOW_AWS_APPLY is true: set it to false in .env except for the baseline apply and sync" in lines and api.methods == {"GET"} and TOKEN not in text
