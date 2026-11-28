"""Run terraform with an environment built from scratch (intentguard.target.terraform_env). Not part of the verifier.

Rules (tested on fakes only: a fake subprocess; terraform itself was run against LocalStack by hand, see the plan
fixtures under tests/fixtures/plans):
- the child environment is exactly terraform_env(...) plus TF_IN_AUTOMATION, TF_INPUT and, for LocalStack, the
  endpoint variable;
- only init, validate, plan, show and apply are allowed; destroy and everything else is refused;
- apply is refused unless the target is localstack with a loopback endpoint, whatever ALLOW_AWS_APPLY says (for now);
- output is scrubbed of any key, secret or token before it can reach an error message.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from intentguard.config import ConfigError
from intentguard.target import LOCALSTACK, TargetSettings, _is_loopback_endpoint, terraform_env

ALLOWED_COMMANDS = frozenset({"init", "validate", "plan", "show", "apply"})
TIMEOUT_SECONDS = 300


class TerraformError(ConfigError):
    """terraform failed or was refused. The message never contains a credential."""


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
    return env


def _scrub(text: str, settings: TargetSettings) -> str:
    for secret in (settings.access_key_id, settings.secret_access_key, settings.session_token):
        if secret:
            text = text.replace(secret, "<hidden>")
    return text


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
) -> str:
    """Run `terraform <command> <args>` in `cwd` and return stdout. Raises TerraformError on refusal or failure."""
    if command not in ALLOWED_COMMANDS:
        raise TerraformError("this terraform command is not allowed")
    if command == "apply" and not (settings.target == LOCALSTACK and _is_loopback_endpoint(settings.endpoint)):
        raise TerraformError("apply is refused: it is only allowed against LocalStack on a loopback endpoint")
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
