"""Produce the plan JSON that the gate checks: terraform init, plan -out, show -json, through terraform_runner.

Outside the verifier and the gate (they must not import this). LocalStack (loopback) or real AWS: for TARGET=aws the vpc
named in the var file must be on ALLOWED_VPC_IDS and the runner checks the caller identity before the plan. There is no
apply here, and the saved plan file stays in the work folder for a later, separately authorised apply. Tested on fakes only
(a fake subprocess); one real run against LocalStack 4.14.0 was observed by hand. Not yet run against real AWS.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from intentguard import terraform_runner as runner
from intentguard.target import AWS, LOCALSTACK, TargetSettings, TargetError, _is_loopback_endpoint, require_allowed_vpc

PLAN_FILE = "intentguard.plan.bin"


def _require_vpc_in_var_file(settings: TargetSettings, workdir: str | Path, var_file: str | None) -> None:
    """Real AWS: the var file must name a vpc_id, and it must be on ALLOWED_VPC_IDS. Refused before terraform runs."""
    if not var_file:
        raise runner.TerraformError("a var file naming the vpc is required with TARGET=aws")
    path = Path(var_file) if Path(var_file).is_absolute() else Path(workdir) / var_file
    try:
        vpc = json.loads(path.read_text(encoding="utf-8")).get("vpc_id")
    except (OSError, ValueError, AttributeError):
        raise runner.TerraformError("the var file could not be read") from None
    try:
        require_allowed_vpc(settings, vpc)
    except TargetError as problem:
        raise runner.TerraformError(str(problem)) from None


def produce_plan(settings: TargetSettings, workdir: str | Path, var_file: str | None = None, **kw: Any) -> dict:
    """init, plan and show -json in `workdir`; returns the parsed plan. Raises TerraformError on refusal or failure."""
    if settings.target == AWS:
        _require_vpc_in_var_file(settings, workdir, var_file)
    elif settings.target != LOCALSTACK or not _is_loopback_endpoint(settings.endpoint):
        raise runner.TerraformError("plans are only produced against LocalStack on a loopback endpoint or real AWS")
    runner.init(settings, workdir, **kw)
    runner.plan(settings, workdir, PLAN_FILE, var_file, **kw)
    return runner.show_json(settings, workdir, PLAN_FILE, **kw)
