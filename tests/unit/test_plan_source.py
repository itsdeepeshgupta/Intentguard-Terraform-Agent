"""produce_plan: init, plan, show -json through the runner. Tested on fakes only (a fake subprocess)."""

import json
import subprocess

import pytest

from intentguard import plan_source as P
from intentguard.target import TargetSettings
from intentguard.terraform_runner import TerraformError
from tests.creds import make_aws_key_id

LOCAL = TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566")
PLAN = {"format_version": "1.2", "resource_changes": []}


class FakeRun:
    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        sub = cmd[1]
        if sub == self.fail_on:
            return subprocess.CompletedProcess(cmd, 1, "", "boom")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(PLAN) if sub == "show" else "", "")


def test_it_runs_init_plan_show_in_order_and_returns_the_parsed_plan(tmp_path):
    run = FakeRun()
    assert P.produce_plan(LOCAL, tmp_path, "vars.json", runner=run) == PLAN
    assert [c[0][1] for c in run.calls] == ["init", "plan", "show"]
    assert f"-out={P.PLAN_FILE}" in run.calls[1][0] and "-var-file=vars.json" in run.calls[1][0]
    assert run.calls[2][0][-1] == P.PLAN_FILE and "-json" in run.calls[2][0]
    assert all(c[1]["cwd"] == str(tmp_path) for c in run.calls)


def test_every_call_gets_the_from_scratch_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", make_aws_key_id())
    monkeypatch.setenv("AWS_PROFILE", "ambient")
    run = FakeRun()
    P.produce_plan(LOCAL, tmp_path, runner=run)
    for _, kwargs in run.calls:
        env = kwargs["env"]
        assert env["AWS_ACCESS_KEY_ID"] == "test" and "AWS_PROFILE" not in env and env["TF_VAR_target"] == "localstack"


def test_apply_is_never_called(tmp_path):
    run = FakeRun()
    P.produce_plan(LOCAL, tmp_path, runner=run)
    assert "apply" not in [c[0][1] for c in run.calls]


@pytest.mark.parametrize(
    "settings",
    [
        TargetSettings(target="aws", region="ap-south-1", profile="dev", allowed_account_ids=("123456789012",)),
        TargetSettings(target="aws", region="ap-south-1", endpoint="http://localhost:4566", profile="dev", allowed_account_ids=("123456789012",)),
        TargetSettings(target="localstack", region="us-east-1", endpoint="https://s3.amazonaws.com"),
        TargetSettings(target="localstack", region="us-east-1", endpoint=""),
    ],
)
def test_anything_but_localstack_on_loopback_is_refused_before_anything_runs(tmp_path, settings):
    run = FakeRun()
    with pytest.raises(TerraformError):
        P.produce_plan(settings, tmp_path, runner=run)
    assert run.calls == []


@pytest.mark.parametrize("stage,ran", [("init", ["init"]), ("plan", ["init", "plan"]), ("show", ["init", "plan", "show"])])
def test_a_failing_stage_stops_the_run_and_raises(tmp_path, stage, ran):
    run = FakeRun(fail_on=stage)
    with pytest.raises(TerraformError):
        P.produce_plan(LOCAL, tmp_path, runner=run)
    assert [c[0][1] for c in run.calls] == ran
