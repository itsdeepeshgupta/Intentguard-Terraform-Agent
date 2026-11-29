"""Run terraform with an environment built from scratch (intentguard.target.terraform_env). Not part of the verifier.

Rules (tested on fakes only: a fake subprocess; terraform itself was run against LocalStack by hand, see the plan
fixtures under tests/fixtures/plans):
- the child environment is exactly terraform_env(...) plus TF_IN_AUTOMATION, TF_INPUT and, for LocalStack, the
  endpoint variable;
- only init, validate, plan, show and apply are allowed; destroy and everything else is refused;
- apply on LocalStack needs a loopback endpoint. Apply on real AWS needs ALLOW_AWS_APPLY == "true" AND an ApplyPermit that
  only intentguard.aws_guard.authorize_apply issues, for exactly the saved plan file (its sha256 is re-checked here), and
  nothing but `terraform apply <planfile>` is accepted (never a fresh plan, never extra arguments);
- with TARGET=aws every plan and apply is preceded by an sts get-caller-identity check against ALLOWED_AWS_ACCOUNT_IDS;
- output is scrubbed of any key, secret or token before it can reach an error message.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from intentguard.config import ConfigError
from intentguard.target import AWS, LOCALSTACK, TargetSettings, _is_loopback_endpoint, require_allowed_account, terraform_env

ALLOWED_COMMANDS = frozenset({"init", "validate", "plan", "show", "apply"})
TIMEOUT_SECONDS = 300


class TerraformError(ConfigError):
    """terraform failed or was refused. The message never contains a credential."""


_ISSUER = object()  # only issue_permit() hands this out; a permit built by hand does not carry it


@dataclass(frozen=True)
class ApplyPermit:
    """Permission to apply ONE saved plan file on real AWS. Issued by intentguard.aws_guard.authorize_apply only."""

    plan_file: str
    plan_sha256: str
    _token: object = field(default=None, repr=False, compare=False)


def issue_permit(plan_file: str, plan_sha256: str) -> ApplyPermit:
    """Called by intentguard.aws_guard.authorize_apply after every guard passed. Nothing else may call it."""
    return ApplyPermit(plan_file, plan_sha256, _ISSUER)


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def child_env(settings: TargetSettings, *, path: str | None = None, home: str | None = None) -> dict[str, str]:
    """The complete child environment. `path` and `home` default to the process PATH and HOME (HOME is only used
    for an aws profile); nothing else is read from os.environ."""
    env = terraform_env(
        settings,
        path=path if path is not None else os.environ.get("PATH", ""),
        home=home if home is not None else os.environ.get("HOME"),
    )
    env["TF_IN_AUTOMATION"] = "1"
    env["TF_INPUT"] = "0"
    if settings.target == LOCALSTACK:
        env["TF_VAR_localstack_endpoint"] = settings.endpoint
    else:
        env["TF_VAR_region"] = settings.region
    return env


def _scrub(text: str, settings: TargetSettings) -> str:
    for secret in (settings.access_key_id, settings.secret_access_key, settings.session_token):
        if secret:
            text = text.replace(secret, "<hidden>")
    return text


def caller_identity(
    settings: TargetSettings, *, runner: Callable[..., Any] = subprocess.run, path: str | None = None, home: str | None = None,
    aws_binary: str | None = None,
) -> str:  # fmt: skip
    """`aws sts get-caller-identity` with the same from-scratch environment, the account id returned. Only for TARGET=aws:
    the account must be on ALLOWED_AWS_ACCOUNT_IDS, else TargetError. Output and errors never carry a credential."""
    if settings.target != AWS:
        raise TerraformError("the caller identity is only checked for TARGET=aws")
    env = child_env(settings, path=path, home=home)
    exe = aws_binary or shutil.which("aws", path=env.get("PATH")) or "aws"
    try:
        result = runner([exe, "sts", "get-caller-identity", "--output", "json"], env=env, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TerraformError(f"the caller identity could not be read ({type(exc).__name__})") from None
    if result.returncode != 0:
        raise TerraformError("the caller identity could not be read (sts get-caller-identity failed)")
    try:
        account = json.loads(result.stdout or "")["Account"]
    except (ValueError, KeyError, TypeError):
        raise TerraformError("the caller identity answer could not be read") from None
    require_allowed_account(settings, account)
    return account


def _check_permit(settings: TargetSettings, args: list[str], permit: Any, cwd: str | Path) -> None:
    if not settings.allow_apply:
        raise TerraformError("apply is refused: ALLOW_AWS_APPLY is not true")
    if not isinstance(permit, ApplyPermit) or permit._token is not _ISSUER:
        raise TerraformError("apply is refused: no valid apply permit")
    if args != ["-input=false", "-no-color", permit.plan_file]:
        raise TerraformError("apply is refused: only `terraform apply <the permitted saved plan file>` is accepted")
    plan = Path(cwd) / permit.plan_file
    if not plan.is_file() or file_sha256(plan) != permit.plan_sha256:
        raise TerraformError("apply is refused: the saved plan file changed since it was approved")


def run_terraform(
    command: str,
    args: list[str],
    settings: TargetSettings,
    cwd: str | Path,
    *,
    runner: Callable[..., Any] = subprocess.run,
    path: str | None = None,
    home: str | None = None,
    binary: str | None = None,
    aws_binary: str | None = None,
    permit: ApplyPermit | None = None,
) -> str:
    """Run `terraform <command> <args>` in `cwd` and return stdout. Raises TerraformError on refusal or failure."""
    if command not in ALLOWED_COMMANDS:
        raise TerraformError("this terraform command is not allowed")
    if command == "apply":
        if settings.target == LOCALSTACK:
            if not _is_loopback_endpoint(settings.endpoint):
                raise TerraformError("apply is refused: LocalStack must be on a loopback endpoint")
        elif settings.target == AWS:
            _check_permit(settings, args, permit, cwd)
        else:
            raise TerraformError("apply is refused for this target")
    if settings.target == AWS and command in ("plan", "apply"):
        caller_identity(settings, runner=runner, path=path, home=home, aws_binary=aws_binary)
    env = child_env(settings, path=path, home=home)
    exe = binary or shutil.which("terraform", path=env.get("PATH")) or "terraform"
    try:
        result = runner(
            [exe, command, *args],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TerraformError(f"terraform could not be run ({type(exc).__name__})") from None
    if result.returncode != 0:
        detail = _scrub((result.stderr or "").strip()[-2000:], settings)
        raise TerraformError(f"terraform {command} failed (exit {result.returncode}): {detail}")
    return result.stdout or ""


def init(settings: TargetSettings, cwd: str | Path, **kw: Any) -> str:
    return run_terraform("init", ["-input=false", "-no-color"], settings, cwd, **kw)


def plan(settings: TargetSettings, cwd: str | Path, out: str, var_file: str | None = None, **kw: Any) -> str:
    args = ["-input=false", "-no-color", f"-out={out}"] + ([f"-var-file={var_file}"] if var_file else [])
    return run_terraform("plan", args, settings, cwd, **kw)


def show_json(settings: TargetSettings, cwd: str | Path, plan_file: str, **kw: Any) -> dict:
    """`terraform show -json <plan_file>`, parsed. Raises TerraformError when the output is not a JSON object."""
    text = run_terraform("show", ["-json", "-no-color", plan_file], settings, cwd, **kw)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise TerraformError("terraform show did not return JSON") from None
    if not isinstance(data, dict):
        raise TerraformError("terraform show did not return a JSON object")
    return data


def apply(settings: TargetSettings, cwd: str | Path, plan_file: str, **kw: Any) -> str:
    """Apply a saved plan. Refused unless TARGET=localstack (checked again inside run_terraform)."""
    return run_terraform("apply", ["-input=false", "-no-color", plan_file], settings, cwd, **kw)
