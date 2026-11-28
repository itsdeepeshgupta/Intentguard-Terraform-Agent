"""Produce the plan JSON that the gate checks: terraform init, plan -out, show -json, through terraform_runner.

Outside the verifier and the gate (they must not import this). LocalStack only for now: a settings object for any
other target is refused before anything runs. There is no apply here. Tested on fakes only (a fake subprocess); one
real run against LocalStack 4.14.0 was observed by hand (see the session report).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from intentguard import terraform_runner as runner
from intentguard.target import LOCALSTACK, TargetSettings, _is_loopback_endpoint

PLAN_FILE = "intentguard.plan.bin"


def produce_plan(settings: TargetSettings, workdir: str | Path, var_file: str | None = None, **kw: Any) -> dict:
    """init, plan and show -json in `workdir`; returns the parsed plan. Raises TerraformError on refusal or failure."""
    if settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):
        raise runner.TerraformError("plans are only produced against LocalStack on a loopback endpoint for now")
    runner.init(settings, workdir, **kw)
    runner.plan(settings, workdir, PLAN_FILE, var_file, **kw)
    return runner.show_json(settings, workdir, PLAN_FILE, **kw)
