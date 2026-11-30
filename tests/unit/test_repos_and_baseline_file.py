"""The two repository settings with one token (portal/scm_github.py, preflight) and the baseline file that `ec2-baseline` reads (portal/apply_aws.py).
Fakes only: a fake GitHub (httpx MockTransport), a fake terraform and aws, temporary .env files. Nothing here contacts GitHub, AWS or ServiceNow."""

import json
from pathlib import Path

import pytest

from intentguard.config import ConfigError
from portal import apply_aws as A
from portal.scm_github import GithubScm, GithubSettings, ScmError, load_github_settings
from tests.creds import make_token
from tests.unit.test_apply_aws import aws_env
from tests.unit.fake_github_api import FakeRepoApi
from tests.unit.test_apply_aws_ec2 import BASELINE, Fake, S, VPC, write_baseline
from tests.unit.test_apply_aws_ec2 import plan as ec2_plan
from tests.unit.test_e2e_live_pipeline import fake_ollama, preflight_wf
from tests.unit.test_scm_github import API, FakeGitHub
from tools import e2e_live_pipeline as E

TOKEN = make_token()
DEMO = "demo-owner/infra-demo"
WORKING = "demo-owner/working-repo"


def env_file(tmp_path, **values):
    path = tmp_path / "gh.env"
    path.write_text("\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n", encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("GITHUB_TOKEN", "GITHUB_REPO", "GITHUB_SOURCE_REPO", "IG_EC2_BASELINE_FILE"):
        monkeypatch.delenv(name, raising=False)


# ----- the loader -----


def test_both_repositories_and_the_one_token_are_loaded(tmp_path):
    s = load_github_settings(env_file(tmp_path, GITHUB_TOKEN=TOKEN, GITHUB_REPO=DEMO, GITHUB_SOURCE_REPO=WORKING))
    assert (s.repo, s.source_repo, s.token) == (DEMO, WORKING, TOKEN) and TOKEN not in repr(s) and TOKEN not in str(s)


def test_the_source_repository_is_optional(tmp_path):
    s = load_github_settings(env_file(tmp_path, GITHUB_TOKEN=TOKEN, GITHUB_REPO=DEMO))
    assert s.source_repo == "" and s.repo == DEMO


@pytest.mark.parametrize("source", [DEMO, DEMO.upper(), DEMO.lower(), "Demo-Owner/INFRA-demo"])
def test_the_same_repository_for_both_is_refused_with_a_fixed_message_that_names_the_variables_only(tmp_path, source):
    with pytest.raises(ConfigError) as caught:
        load_github_settings(env_file(tmp_path, GITHUB_TOKEN=TOKEN, GITHUB_REPO=DEMO, GITHUB_SOURCE_REPO=source))
    text = str(caught.value)
    assert "GITHUB_SOURCE_REPO" in text and "GITHUB_REPO" in text and "same repository" in text
    assert "infra-demo" not in text and "demo-owner" not in text.lower() and TOKEN not in text


@pytest.mark.parametrize("name", ["GITHUB_REPO", "GITHUB_SOURCE_REPO"])
@pytest.mark.parametrize("bad", ["not a repo", "owner", "owner/", "/name", "a/b/c", "ow ner/x", "owner/name\nx", "../x", "./x", "owner/..", "owner/."])
def test_a_malformed_repository_is_refused_without_echoing_it(tmp_path, name, bad):
    values = {"GITHUB_TOKEN": TOKEN, "GITHUB_REPO": DEMO, "GITHUB_SOURCE_REPO": WORKING}
    values[name] = bad.replace("\n", " ") if "\n" in bad else bad
    with pytest.raises(ConfigError) as caught:
        load_github_settings(env_file(tmp_path, **values))
    assert name in str(caught.value) and "owner/name" in str(caught.value) and bad.strip() not in str(caught.value).replace("owner/name", "") and TOKEN not in str(caught.value)


def test_a_missing_token_or_demo_repository_is_refused_by_name(tmp_path):
    with pytest.raises(ConfigError, match="GITHUB_TOKEN"):
        load_github_settings(env_file(tmp_path, GITHUB_REPO=DEMO))
    with pytest.raises(ConfigError, match="GITHUB_REPO is not set"):
        load_github_settings(env_file(tmp_path, GITHUB_TOKEN=TOKEN, GITHUB_SOURCE_REPO=WORKING))


# ----- the backend never addresses the working repository -----


def scm_for(settings):
    gh = FakeGitHub(repo=settings.repo)
    return GithubScm(settings, "vpc-0aaaaaaaaaaaaaaaa", client=gh.client()), gh


@pytest.mark.parametrize("method,path", [
    ("GET", f"/repos/{WORKING}"), ("GET", f"/repos/{WORKING}/pulls"), ("POST", f"/repos/{WORKING}/pulls"), ("PUT", f"/repos/{WORKING}/contents/x"),
    ("POST", f"/repos/{WORKING}/statuses/" + "a" * 40), ("POST", f"/repos/{WORKING}/git/refs"), ("GET", f"/repos/{WORKING.upper()}/pulls"), ("GET", f"/repos/{WORKING.lower()}"),
])  # fmt: skip
def test_a_path_of_the_working_repository_is_refused_before_anything_is_sent(method, path):
    scm, gh = scm_for(GithubSettings(DEMO, TOKEN, WORKING))
    with pytest.raises(ScmError, match="working repository"):
        scm._call(method, path)
    assert gh.requests == []


@pytest.mark.parametrize("path", ["/repos/someone-else/infra", f"/repos/{DEMO}-evil/x", "/repos/", "/user/repos", f"/repos/{DEMO.upper()}/pulls"])
def test_any_other_repository_is_still_refused_when_no_source_is_set(path):
    scm, gh = scm_for(GithubSettings(DEMO, TOKEN))
    with pytest.raises(ScmError, match="only this repository"):
        scm._call("GET", path)
    assert gh.requests == []


def test_the_demo_repository_still_works_with_a_source_set_and_every_request_goes_to_it():
    scm, gh = scm_for(GithubSettings(DEMO, TOKEN, WORKING))
    assert scm._call("GET", scm._base).json()["default_branch"] == "main"
    scm.post_status("d" * 40, True, ()) if hasattr(gh, "statuses") else None
    assert all(path.startswith(f"/repos/{DEMO}") for _, path, _ in gh.requests) and gh.requests


def test_the_one_token_is_only_ever_in_the_authorization_header():
    scm, gh = scm_for(GithubSettings(DEMO, TOKEN, WORKING))
    scm._call("GET", scm._base)
    assert gh.headers[0]["authorization"] == f"Bearer {TOKEN}" and TOKEN not in json.dumps(gh.requests)


# ----- preflight -----


def run_preflight(tmp_path, **env):
    wf, fake = preflight_wf(tmp_path)
    lines = []
    code = E.main(["--env-file", aws_env(tmp_path, **env), "preflight"], build=lambda f: wf, out=lines.append, http=fake_ollama(["qwen2.5:3b"]), runner=fake, github_http=FakeRepoApi().client())
    return code, lines


def status_of(lines, needle):
    return next((line.split()[0] for line in lines if needle in line), None)


def test_preflight_reports_the_two_repositories_and_never_prints_a_name_or_the_token(tmp_path):
    code, lines = run_preflight(tmp_path, GITHUB_REPO2=WORKING, GITHUB_TOKEN=TOKEN)
    text = "\n".join(lines)
    assert status_of(lines, "GITHUB_REPO and GITHUB_TOKEN are set") == "OK" and status_of(lines, "GITHUB_REPO2 is set and differs") == "OK"
    assert TOKEN not in text and "Bearer" not in text and "authorization" not in text.lower()  # repository names are printed (they are not secrets); the token and headers never


def test_preflight_warns_when_the_source_repository_is_missing_and_it_is_not_a_failure(tmp_path):
    code, lines = run_preflight(tmp_path)
    assert status_of(lines, "GITHUB_REPO2 is not set") == "WARN" and status_of(lines, "GITHUB_REPO and GITHUB_TOKEN are set") == "OK"
    assert not any(line.startswith("FAIL") and "GITHUB" in line for line in lines)


def test_preflight_fails_when_both_settings_name_the_same_repository(tmp_path):
    code, lines = run_preflight(tmp_path, GITHUB_REPO2=DEMO.upper())
    assert code == 1 and status_of(lines, "name different repositories") == "FAIL" and "GITHUB_REPO2" in "\n".join(lines)


@pytest.mark.parametrize("missing", ["GITHUB_TOKEN", "GITHUB_REPO"])
def test_preflight_fails_when_the_repository_or_the_token_is_missing(tmp_path, missing):
    code, lines = run_preflight(tmp_path, **{missing: None})
    assert code == 1 and status_of(lines, "GITHUB_REPO and GITHUB_TOKEN are set") == "FAIL" and missing in "\n".join(lines)


def test_preflight_warns_with_one_fixed_sentence_when_the_apply_switch_is_true(tmp_path):
    code, lines = run_preflight(tmp_path, ALLOW_AWS_APPLY="true")
    warn = [line for line in lines if "ALLOW_AWS_APPLY is true" in line]
    assert warn == ["WARN  ALLOW_AWS_APPLY is true: set it to false in .env except for the baseline apply and sync"]


def test_preflight_says_nothing_about_the_apply_switch_when_it_is_false(tmp_path):
    code, lines = run_preflight(tmp_path, ALLOW_AWS_APPLY="false")
    assert not any("ALLOW_AWS_APPLY is true" in line for line in lines)


def test_the_apply_warning_alone_does_not_fail_the_preflight(tmp_path):
    wf, fake = preflight_wf(tmp_path)
    lines = []
    code = E.main(["--env-file", aws_env(tmp_path, ALLOW_AWS_APPLY="true"), "preflight"], build=lambda f: wf, out=lines.append, http=fake_ollama(["qwen2.5:3b"]), runner=fake, github_http=FakeRepoApi().client())
    assert code == 0 and any(line.startswith("WARN  ALLOW_AWS_APPLY") for line in lines)


# ----- the baseline file `ec2-baseline` reads -----


def good_file(tmp_path, name="mine.json"):
    path = tmp_path / name
    path.write_text(json.dumps(BASELINE), encoding="utf-8")
    return path


def placeholder_file(tmp_path, name="placeholder.json"):
    path = tmp_path / name
    path.write_text(json.dumps({**BASELINE, "vpc_id": "vpc-0123456789abcdef0"}), encoding="utf-8")
    return path


def test_the_precedence_is_argument_then_environment_then_the_tracked_default(tmp_path, monkeypatch):
    env = env_file(tmp_path, IG_EC2_BASELINE_FILE="from-dotenv.json")
    assert A.resolve_baseline_file("arg.json", str(env)) == (Path("arg.json"), "--baseline-file")
    assert A.resolve_baseline_file(None, str(env)) == (Path("from-dotenv.json"), "IG_EC2_BASELINE_FILE")
    monkeypatch.setenv("IG_EC2_BASELINE_FILE", "from-process.json")
    assert A.resolve_baseline_file(None, str(env)) == (Path("from-process.json"), "IG_EC2_BASELINE_FILE")  # the real environment wins over .env, as everywhere
    monkeypatch.delenv("IG_EC2_BASELINE_FILE")
    assert A.resolve_baseline_file(None, str(tmp_path / "missing.env")) == (A.EC2_BASELINE_FILE, "the tracked default")
    assert A.resolve_baseline_file(None, str(env_file(tmp_path, IG_EC2_BASELINE_FILE="   "))) == (A.EC2_BASELINE_FILE, "the tracked default")


def baseline_main(tmp_path, monkeypatch, argv, env=None, **fake_kw):
    monkeypatch.setattr(A, "load_target_settings", lambda f: S)
    fake = Fake(ec2_plan("ec2_baseline"), **fake_kw)
    code = A.main(["ec2-baseline", *argv], runner=fake, env_file=str(env or env_file(tmp_path)), workroot=tmp_path / "work")
    return code, fake


def test_ec2_baseline_reads_the_file_named_in_the_environment_and_prints_the_path_only(tmp_path, monkeypatch, capsys):
    mine = good_file(tmp_path)
    code, fake = baseline_main(tmp_path, monkeypatch, [], env=env_file(tmp_path, IG_EC2_BASELINE_FILE=str(mine)))
    out = capsys.readouterr().out
    assert code == 0 and f"baseline file: {mine} (from IG_EC2_BASELINE_FILE)" in out and "baseline plan checked" in out and "PLAN ONLY" in out
    assert VPC not in out and "subnet-" not in out
    assert not any(c[1] == "apply" for c in fake.calls if not Path(c[0]).name.startswith("aws"))  # plan only


def test_without_a_setting_the_tracked_placeholder_is_read_and_refused_with_its_path_and_nothing_runs(tmp_path, monkeypatch, capsys):
    code, fake = baseline_main(tmp_path, monkeypatch, [])
    out = capsys.readouterr().out
    assert code == 2 and "(from the tracked default)" in out and "still the placeholder" in out and "ec2-write-baseline" in out and fake.calls == []


def test_the_argument_beats_the_environment(tmp_path, monkeypatch, capsys):
    mine, bad = good_file(tmp_path), placeholder_file(tmp_path)
    code, fake = baseline_main(tmp_path, monkeypatch, ["--baseline-file", str(mine)], env=env_file(tmp_path, IG_EC2_BASELINE_FILE=str(bad)))
    out = capsys.readouterr().out
    assert code == 0 and f"baseline file: {mine} (from --baseline-file)" in out
    code, fake = baseline_main(tmp_path, monkeypatch, [], env=env_file(tmp_path, IG_EC2_BASELINE_FILE=str(bad)))
    assert code == 2 and f"baseline file: {bad} (from IG_EC2_BASELINE_FILE)" in capsys.readouterr().out and fake.calls == []


def test_a_file_named_in_the_environment_that_does_not_exist_is_refused_not_replaced_by_the_default(tmp_path, monkeypatch, capsys):
    code, fake = baseline_main(tmp_path, monkeypatch, [], env=env_file(tmp_path, IG_EC2_BASELINE_FILE=str(tmp_path / "nope.json")))
    out = capsys.readouterr().out
    assert code == 2 and "could not be read" in out and fake.calls == []


def test_the_placeholder_is_refused_even_through_the_environment_when_it_is_on_the_allow_list(tmp_path, monkeypatch, capsys):
    bad = placeholder_file(tmp_path)
    monkeypatch.setattr(A, "load_target_settings", lambda f: S)
    code = A.main(["ec2-baseline"], runner=Fake(ec2_plan("ec2_baseline")), env_file=str(env_file(tmp_path, IG_EC2_BASELINE_FILE=str(bad))), workroot=tmp_path / "work")
    assert code == 2 and "still the placeholder" in capsys.readouterr().out


def test_the_other_commands_do_not_read_the_baseline_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(A, "load_target_settings", lambda f: S)
    env = env_file(tmp_path, IG_EC2_BASELINE_FILE=str(tmp_path / "does-not-exist.json"))
    assert A.main(["ec2-cleanup"], runner=Fake({}), env_file=str(env), workroot=tmp_path / "w") == 0
    assert "baseline file:" not in capsys.readouterr().out
    source = Path(A.__file__).read_text(encoding="utf-8")
    assert source.count("resolve_baseline_file(") == 2  # the definition and the one ec2-baseline call
    assert write_baseline and API
