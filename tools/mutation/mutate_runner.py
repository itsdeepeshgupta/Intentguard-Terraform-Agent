"""Mutation checks for intentguard/terraform_runner.py (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_runner.py
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

M = [
    ("destroy is allowed", [('frozenset({"init", "validate", "plan", "show", "apply"})', 'frozenset({"init", "validate", "plan", "show", "apply", "destroy"})')]),
    ("the command allow-list is not checked", [("    if command not in ALLOWED_COMMANDS:", "    if False:")]),
    ("apply guard dropped", [('    if command == "apply" and not (settings.target == LOCALSTACK and _is_loopback_endpoint(settings.endpoint)):', "    if False:")]),
    ("apply allowed for aws when ALLOW_AWS_APPLY is true", [('    if command == "apply" and not (settings.target == LOCALSTACK and _is_loopback_endpoint(settings.endpoint)):', '    if command == "apply" and not (settings.apply_allowed and _is_loopback_endpoint(settings.endpoint)):')]),
    ("apply loopback check dropped", [("(settings.target == LOCALSTACK and _is_loopback_endpoint(settings.endpoint))", "(settings.target == LOCALSTACK)")]),
    ("apply only checks the endpoint, not the target", [("(settings.target == LOCALSTACK and _is_loopback_endpoint(settings.endpoint))", "(_is_loopback_endpoint(settings.endpoint))")]),
    ("the child env also gets os.environ", [("    env = terraform_env(\n", "    import os as _o\n    env = dict(_o.environ)\n    env.update(terraform_env(\n")]),
    ("stderr is not scrubbed", [("        detail = _scrub((result.stderr or \"\").strip()[-2000:], settings)", "        detail = (result.stderr or \"\").strip()[-2000:]")]),
    ("only the secret key is scrubbed", [("    for secret in (settings.access_key_id, settings.secret_access_key, settings.session_token):", "    for secret in (settings.secret_access_key,):")]),
    ("the endpoint variable is also set for aws", [("    if settings.target == LOCALSTACK:\n        env[\"TF_VAR_localstack_endpoint\"]", "    if True:\n        env[\"TF_VAR_localstack_endpoint\"]")]),
    ("TF_IN_AUTOMATION not set", [('    env["TF_IN_AUTOMATION"] = "1"\n', "")]),
    ("TF_INPUT not set", [('    env["TF_INPUT"] = "0"\n', "")]),
    ("show_json accepts a non-object", [("    if not isinstance(data, dict):\n        raise TerraformError(\"terraform show did not return a JSON object\")\n", "")]),
    ("show_json hides a JSON error", [("        raise TerraformError(\"terraform show did not return JSON\") from None", "        return {}")]),
    ("a non-zero exit is ignored", [("    if result.returncode != 0:", "    if False:")]),
    ("an OS error leaks its message", [("raise TerraformError(f\"terraform could not be run ({type(exc).__name__})\") from None", "raise TerraformError(f\"terraform could not be run ({exc})\") from None")]),
    ("cwd is not passed", [("            cwd=str(cwd),\n", "")]),
    ("the process env is not replaced (env argument dropped)", [("            env=env,\n", "")]),
    ("the given path is ignored for the binary lookup", [("shutil.which(\"terraform\", path=env.get(\"PATH\"))", "shutil.which(\"terraform\")")]),
]

sys.exit(run("intentguard/terraform_runner.py", ["tests/unit/test_terraform_runner.py"], M))
