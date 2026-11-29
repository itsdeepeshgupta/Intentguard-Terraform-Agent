"""The terraform runner, tested on fakes only: a fake subprocess records what it was given. No terraform is run."""

import json
import subprocess

import pytest

from intentguard import terraform_runner as R
from intentguard.target import TargetSettings
from intentguard.terraform_runner import TerraformError
from tests.creds import ambient_value, make_aws_key_id, make_secret_key, make_token

REAL_KEY = make_aws_key_id()
REAL_SECRET = make_secret_key()
REAL_TOKEN = make_token()

LOCAL = TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566")
AWS = TargetSettings(
    target="aws", region="ap-south-1", access_key_id=REAL_KEY, secret_access_key=REAL_SECRET,
    session_token=REAL_TOKEN, allowed_account_ids=("123456789012",), allow_apply=True,
)  # fmt: skip


class FakeRun:
    def __init__(self, stdout="", stderr="", returncode=0, raises=None):
        self.calls = []
        self.result = subprocess.CompletedProcess([], returncode, stdout, stderr)
        self.raises = raises

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.raises:
            raise self.raises
        return self.result


class AwsRun(FakeRun):
    """Answers `aws sts get-caller-identity` with an allowed account, everything else like FakeRun."""

    def __call__(self, cmd, **kwargs):
        if cmd[1:3] == ["sts", "get-caller-identity"]:
            self.calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"Account": "123456789012"}), "")
        return super().__call__(cmd, **kwargs)


@pytest.fixture(autouse=True)
def ambient(monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": make_aws_key_id(), "AWS_SECRET_ACCESS_KEY": ambient_value(), "AWS_PROFILE": "ambient",
        "AWS_ENDPOINT_URL": "https://ambient.example", "TF_VAR_other": "ambient", "TF_LOG": "TRACE",
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")


def test_the_child_env_is_built_from_scratch_for_localstack():
    run = FakeRun()
    R.init(LOCAL, "/work", runner=run)
    env = run.calls[0][1]["env"]
    assert set(env) == {
        "PATH", "TF_VAR_target", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "AWS_DEFAULT_REGION",
        "AWS_ENDPOINT_URL", "AWS_EC2_METADATA_DISABLED", "TF_IN_AUTOMATION", "TF_INPUT", "TF_VAR_localstack_endpoint",
    }  # fmt: skip
    assert env["AWS_ACCESS_KEY_ID"] == "test" and env["AWS_SECRET_ACCESS_KEY"] == "test"
    assert env["TF_VAR_localstack_endpoint"] == "http://localhost:4566" and env["TF_VAR_target"] == "localstack"
    flat = " ".join(env.values())
    assert "ambient" not in flat and "TRACE" not in flat


def test_the_child_env_for_aws_has_the_keys_and_no_endpoint():
    env = R.child_env(AWS, path="/usr/bin")
    assert env["AWS_ACCESS_KEY_ID"] == REAL_KEY and env["TF_VAR_target"] == "aws"
    assert "TF_VAR_localstack_endpoint" not in env and "AWS_ENDPOINT_URL" not in env
    assert "ambient" not in " ".join(env.values())


def test_the_env_is_the_only_environment_passed_and_cwd_is_set():
    run = FakeRun()
    R.plan(LOCAL, "/work", "p.bin", "v.json", runner=run)
    cmd, kwargs = run.calls[0]
    assert cmd[1:] == ["plan", "-input=false", "-no-color", "-out=p.bin", "-var-file=v.json"]
    assert kwargs["cwd"] == "/work" and kwargs["env"]["PATH"] == "/usr/bin:/bin"
    assert kwargs["timeout"] == R.TIMEOUT_SECONDS and kwargs["check"] is False


def test_path_is_the_only_thing_taken_from_the_process():
    env = R.child_env(LOCAL)
    assert env["PATH"] == "/usr/bin:/bin" and "HOME" not in env


@pytest.mark.parametrize("command", ["destroy", "import", "state", "console", "force-unlock", "taint", "", "apply; rm"])
def test_other_commands_are_refused_and_nothing_runs(command):
    run = FakeRun()
    with pytest.raises(TerraformError):
        R.run_terraform(command, [], LOCAL, "/work", runner=run)
    assert run.calls == []


@pytest.mark.parametrize("command", ["init", "validate", "plan", "show"])
def test_non_apply_commands_are_allowed_for_aws_too(command):
    run = AwsRun(stdout="{}")
    R.run_terraform(command, [], AWS, "/work", runner=run)
    assert len(run.calls) == (2 if command == "plan" else 1)  # a plan is preceded by the caller-identity check


def test_apply_is_refused_for_aws_even_when_allowed_and_nothing_runs():
    run = FakeRun()
    assert AWS.apply_allowed is True
    with pytest.raises(TerraformError) as err:
        R.apply(AWS, "/work", "p.bin", runner=run)
    assert run.calls == []
    assert REAL_KEY not in str(err.value) and REAL_SECRET not in str(err.value)


def test_apply_is_refused_for_a_localstack_setting_with_a_non_loopback_endpoint():
    run = FakeRun()
    odd = TargetSettings(target="localstack", region="us-east-1", endpoint="https://s3.amazonaws.com")
    with pytest.raises(TerraformError):
        R.apply(odd, "/work", "p.bin", runner=run)
    assert run.calls == []


def test_apply_runs_against_localstack():
    run = FakeRun()
    R.apply(LOCAL, "/work", "p.bin", runner=run)
    assert run.calls[0][0][1:] == ["apply", "-input=false", "-no-color", "p.bin"]


def test_show_json_parses_the_output():
    run = FakeRun(stdout=json.dumps({"format_version": "1.2"}))
    assert R.show_json(LOCAL, "/work", "p.bin", runner=run) == {"format_version": "1.2"}
    assert run.calls[0][0][1:] == ["show", "-json", "-no-color", "p.bin"]


@pytest.mark.parametrize("stdout", ["", "not json", "[1, 2]", "42", "null"])
def test_show_json_rejects_anything_but_a_json_object(stdout):
    with pytest.raises(TerraformError):
        R.show_json(LOCAL, "/work", "p.bin", runner=FakeRun(stdout=stdout))


def test_a_failing_terraform_raises_with_scrubbed_stderr():
    run = AwsRun(stderr=f"Error: bad creds {REAL_KEY} {REAL_SECRET} {REAL_TOKEN}", returncode=1)
    with pytest.raises(TerraformError) as err:
        R.plan(AWS, "/work", "p.bin", runner=run)
    text = str(err.value)
    assert REAL_KEY not in text and REAL_SECRET not in text and REAL_TOKEN not in text
    assert "exit 1" in text and "<hidden>" in text


def test_an_os_error_becomes_a_terraform_error_without_the_message():
    with pytest.raises(TerraformError) as err:
        R.init(LOCAL, "/work", runner=FakeRun(raises=FileNotFoundError("/secret/path/terraform")))
    assert "/secret/path" not in str(err.value)


def test_a_timeout_becomes_a_terraform_error():
    with pytest.raises(TerraformError):
        R.init(LOCAL, "/work", runner=FakeRun(raises=subprocess.TimeoutExpired("terraform", 1)))


def test_the_binary_is_resolved_with_the_given_path(tmp_path):
    exe = tmp_path / "terraform"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    run = FakeRun()
    R.init(LOCAL, "/work", runner=run, path=str(tmp_path))
    assert run.calls[0][0][0] == str(exe)
    assert run.calls[0][1]["env"]["PATH"] == str(tmp_path)


def test_runner_errors_are_config_errors():
    from intentguard.config import ConfigError

    assert issubclass(TerraformError, ConfigError)


def test_apply_is_refused_for_aws_even_with_a_loopback_endpoint_and_the_flag_on():
    """Each guard must hold on its own: the target check does not rely on the endpoint check."""
    run = FakeRun()
    odd = TargetSettings(
        target="aws", region="ap-south-1", endpoint="http://localhost:4566", profile="dev",
        allowed_account_ids=("123456789012",), allow_apply=True,
    )  # fmt: skip
    assert odd.apply_allowed is True
    with pytest.raises(TerraformError):
        R.apply(odd, "/work", "p.bin", runner=run)
    assert run.calls == []
