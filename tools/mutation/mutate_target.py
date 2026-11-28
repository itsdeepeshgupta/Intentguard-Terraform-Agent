"""Mutation checks for intentguard/target.py (written 2026-11-28). Run from the intentguard/ folder:
    .venv/bin/python tools/mutation/mutate_target.py
Each mutation breaks one rule of the target switch; the target tests must fail (CAUGHT). MISSED = test too weak."""

import pathlib
import subprocess
import sys

SRC = pathlib.Path("intentguard/target.py")
orig = SRC.read_text(encoding="utf-8")
TESTS = ["tests/unit/test_target.py", "tests/unit/test_target_isolation.py"]

ENV0 = "    env = TerraformEnv()\n    if path:"

M = [
    ("child env copies ambient AWS_* from os.environ", [
        (ENV0, "    import os\n    env = TerraformEnv({k: v for k, v in os.environ.items() if k.startswith('AWS_')})\n    if path:")]),
    ("child env copies the whole os.environ", [
        (ENV0, "    import os\n    env = TerraformEnv(os.environ)\n    if path:")]),
    ("skip the loopback check", [
        ("    if not _is_loopback_endpoint(endpoint):", "    if False:")]),
    ("loopback check accepts any private address (not only loopback)", [
        ("return ipaddress.ip_address(host).is_loopback", "return ipaddress.ip_address(host).is_private")]),
    ("loopback check matches host by prefix (localhost.evil.com passes)", [
        ('if host.lower() == "localhost":', 'if host.lower().startswith("localhost"):')]),
    ("skip the allow-list (empty list accepted)", [
        ('    allowed = parse_allowed_account_ids(v.get("ALLOWED_AWS_ACCOUNT_IDS"))',
         '    allowed = tuple(e.strip() for e in v.get("ALLOWED_AWS_ACCOUNT_IDS").split(",") if e.strip())')]),
    ("allow-list entries are not validated as 12 digits", [
        ("        if not _ACCOUNT_ID.match(entry):", "        if False:")]),
    ("account_allowed always says yes", [
        ("    return isinstance(account_id, str) and bool(_ACCOUNT_ID.match(account_id)) and account_id in set(allowed)",
         "    return True")]),
    ("account_allowed says yes for an empty list", [
        ("and account_id in set(allowed)", "and (not allowed or account_id in set(allowed))")]),
    ("require_allowed_account never raises", [
        ("    if not account_allowed(account_id, settings.allowed_account_ids):\n        raise TargetError(",
         "    if False:\n        raise TargetError(")]),
    ("apply defaults to true (dataclass default)", [
        ("    allow_apply: bool = False", "    allow_apply: bool = True")]),
    ("apply allowed when the flag is anything non-empty", [
        ('allow_apply=v.get("ALLOW_AWS_APPLY") == "true"', 'allow_apply=bool(v.get("ALLOW_AWS_APPLY"))')]),
    ("apply allowed when the flag is true in any case", [
        ('allow_apply=v.get("ALLOW_AWS_APPLY") == "true"', 'allow_apply=v.get("ALLOW_AWS_APPLY").lower() == "true"')]),
    ("apply flag ignored (aws always applies)", [
        ("        return self.target == LOCALSTACK or self.allow_apply", "        return True")]),
    ("drop the endpoint-override refusal", [
        ("        if value and endpointish:", "        if False:")]),
    ("endpoint refusal only for AWS_ENDPOINT_URL (LOCALSTACK_* ignored)", [
        ('v.items_with_prefix("AWS_ENDPOINT_URL", "LOCALSTACK_")', 'v.items_with_prefix("AWS_ENDPOINT_URL")')]),
    ("endpoint refusal ignores LOCALSTACK_*HOST* names", [
        ('for t in ("ENDPOINT", "HOST"))', 'for t in ("ENDPOINT",))')]),
    ("keys shown in repr (access key)", [
        ('    access_key_id: str = field(default="", repr=False)', '    access_key_id: str = field(default="")')]),
    ("keys shown in repr (secret key)", [
        ('    secret_access_key: str = field(default="", repr=False)', '    secret_access_key: str = field(default="")')]),
    ("token shown in repr", [
        ('    session_token: str = field(default="", repr=False)', '    session_token: str = field(default="")')]),
    ("child env repr shows credentials", [
        ('("<hidden>" if k in _SECRET_ENV_NAMES else v)', "v")]),
    ("localstack child env uses the real keys", [
        ('        env["AWS_ACCESS_KEY_ID"] = FAKE_ACCESS_KEY\n        env["AWS_SECRET_ACCESS_KEY"] = FAKE_SECRET_KEY',
         '        env["AWS_ACCESS_KEY_ID"] = settings.access_key_id or FAKE_ACCESS_KEY\n'
         '        env["AWS_SECRET_ACCESS_KEY"] = settings.secret_access_key or FAKE_SECRET_KEY')]),
    ("localstack child env carries an AWS_PROFILE", [
        ('        env["AWS_EC2_METADATA_DISABLED"] = "true"\n        return env',
         '        env["AWS_EC2_METADATA_DISABLED"] = "true"\n        env["AWS_PROFILE"] = settings.profile or "x"\n        return env')]),
    ("localstack child env passes HOME (shared credential files reachable)", [
        ('    env["TF_VAR_target"] = settings.target\n', '    env["TF_VAR_target"] = settings.target\n    env["HOME"] = home or "/h"\n')]),
    ("TF_VAR_target not set", [
        ('    env["TF_VAR_target"] = settings.target\n', "")]),
    ("an unknown TARGET falls back to localstack instead of an error", [
        ("    raise TargetError(\"TARGET must be 'localstack' or 'aws'\")", "    return _localstack(v)")]),
    ("TARGET defaults to aws", [
        ('v.get("TARGET") or LOCALSTACK', 'v.get("TARGET") or AWS')]),
    ("TARGET compared case-insensitively", [
        ('    target = v.get("TARGET") or LOCALSTACK', '    target = (v.get("TARGET") or LOCALSTACK).lower()')]),
    ("aws region not required", [
        ('    if not region:\n        raise TargetError("AWS_REGION', '    if False:\n        raise TargetError("AWS_REGION')]),
    ("aws credentials not required", [
        ('        if not key:\n            raise TargetError("TARGET=aws needs', '        if False:\n            raise TargetError("TARGET=aws needs')]),
    ("aws accepts a profile together with keys", [
        ("    if profile and (key or secret or token):", "    if False:")]),
    ("half a key pair accepted", [
        ("        if bool(key) != bool(secret):", "        if False:")]),
    ("error message echoes the secret key", [
        ('raise TargetError("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together")',
         'raise TargetError(f"AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together ({key}{secret})")')]),
    ("error message echoes a bad endpoint", [
        ('raise TargetError("LOCALSTACK_ENDPOINT must be', 'raise TargetError(f"{endpoint} LOCALSTACK_ENDPOINT must be')]),
    ("error message echoes a bad TARGET", [
        ('raise TargetError("TARGET must be', 'raise TargetError(f"{target} TARGET must be')]),
    ("error message echoes the refused account id", [
        ('raise TargetError("the caller-identity account is not on', 'raise TargetError(f"{account_id} the caller-identity account is not on')]),
]

missed = []
try:
    for name, pairs in M:
        text = orig
        ok = True
        for old, new in pairs:
            if text.count(old) != 1:
                print(f"N/A     {name}  (text not found or ambiguous: {old[:50]!r})")
                ok = False
                break
            text = text.replace(old, new)
        if not ok:
            missed.append(name)
            continue
        SRC.write_text(text, encoding="utf-8")
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *TESTS],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"CAUGHT  {name}")
        else:
            print(f"MISSED  {name}")
            missed.append(name)
finally:
    SRC.write_text(orig, encoding="utf-8")
print(f"\n{len(M) - len(missed)} caught, {len(missed)} missed or N/A")
sys.exit(1 if missed else 0)
