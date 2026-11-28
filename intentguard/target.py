"""Where Terraform runs: LocalStack (default) or real AWS. Settings and guards only.

No AWS SDK, no network, no Terraform run here. This module decides what a later Terraform subprocess is allowed to
see, and refuses everything unsafe. It lives outside intentguard/verifier/ and is not used by intentguard/collect.py
(tests/unit/test_target_isolation.py): the verdict never depends on where the plan was made.

Rules (tested on fakes only; nothing here has run against real AWS):
- TARGET is `localstack` (default when unset or empty) or `aws`; anything else is an error.
- localstack: the endpoint must be a loopback host. The child environment carries the fake credentials test/test and
  never a real AWS_* value or AWS_PROFILE.
- aws: needs AWS_REGION, either AWS_PROFILE or AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (optional AWS_SESSION_TOKEN),
  and ALLOWED_AWS_ACCOUNT_IDS (comma-separated 12-digit ids; empty means refuse). Any endpoint override means refuse.
  Apply is allowed only when ALLOW_AWS_APPLY is exactly "true".
- The child environment is built from scratch: only a minimal PATH passthrough plus the values above. It never
  copies os.environ's AWS_* variables.
- Keys and tokens are hidden in repr and str, and never appear in an error message.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from intentguard.config import ConfigError, _Values

LOCALSTACK = "localstack"
AWS = "aws"
DEFAULT_LOCALSTACK_ENDPOINT = "http://localhost:4566"
FAKE_ACCESS_KEY = "test"
FAKE_SECRET_KEY = "test"
LOCALSTACK_REGION = "us-east-1"

_PREFIXES = ("AWS_", "LOCALSTACK_", "TARGET", "ALLOWED_AWS_", "ALLOW_AWS_")
_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
_SECRET_ENV_NAMES = {"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY_ID"}


class TargetError(ConfigError):
    """A target setting is missing, invalid or unsafe. The message never contains a key, token or setting value."""


@dataclass(frozen=True)
class TargetSettings:
    target: str
    region: str
    endpoint: str = ""  # localstack only
    profile: str = ""  # aws only
    access_key_id: str = field(default="", repr=False)  # aws only; hidden in repr and str
    secret_access_key: str = field(default="", repr=False)
    session_token: str = field(default="", repr=False)
    allowed_account_ids: tuple[str, ...] = ()
    allow_apply: bool = False  # ALLOW_AWS_APPLY == "true"; only meaningful for aws

    def __str__(self) -> str:
        return repr(self)

    @property
    def apply_allowed(self) -> bool:
        """Local LocalStack may always apply; real AWS only when ALLOW_AWS_APPLY was exactly "true"."""
        return self.target == LOCALSTACK or self.allow_apply


class TerraformEnv(dict):
    """A plain dict for subprocess, but its repr/str show credential variables as hidden."""

    def __repr__(self) -> str:
        shown = {k: ("<hidden>" if k in _SECRET_ENV_NAMES else v) for k, v in self.items()}
        return f"TerraformEnv({shown!r})"

    __str__ = __repr__


def _is_loopback_endpoint(endpoint: str) -> bool:
    try:
        parsed = urlparse(endpoint)
        host = parsed.hostname
        parsed.port  # noqa: B018  (raises ValueError for a bad port)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not host or parsed.username or parsed.password:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_allowed_account_ids(raw: str) -> tuple[str, ...]:
    """Comma-separated 12-digit ids. Empty, or any malformed entry, is an error (the message omits the values)."""
    entries = [e.strip() for e in raw.split(",")]
    entries = [e for e in entries if e]
    if not entries:
        raise TargetError("ALLOWED_AWS_ACCOUNT_IDS is empty: refusing to use real AWS without an allow-list")
    for position, entry in enumerate(entries, start=1):
        if not _ACCOUNT_ID.match(entry):
            raise TargetError(f"ALLOWED_AWS_ACCOUNT_IDS entry {position} is not a 12-digit account id")
    return tuple(dict.fromkeys(entries))


def account_allowed(account_id: object, allowed: tuple[str, ...] | frozenset[str] | list[str]) -> bool:
    """Pure check of a caller-identity account id against the allow-list. Empty list or odd input: False."""
    return isinstance(account_id, str) and bool(_ACCOUNT_ID.match(account_id)) and account_id in set(allowed)


def require_allowed_account(settings: TargetSettings, account_id: object) -> None:
    """Raise TargetError unless the account id is on the allow-list. (The sts call that supplies it comes later.)"""
    if settings.target != AWS:
        return
    if not account_allowed(account_id, settings.allowed_account_ids):
        raise TargetError("the caller-identity account is not on ALLOWED_AWS_ACCOUNT_IDS: refusing")


def load_target_settings(env_file: str | Path | None = ".env") -> TargetSettings:
    """Read TARGET and its guards from the environment, filled from `env_file`. Raises TargetError when unsafe."""
    v = _Values(env_file, prefixes=_PREFIXES)
    target = v.get("TARGET") or LOCALSTACK
    if target == LOCALSTACK:
        return _localstack(v)
    if target == AWS:
        return _aws(v)
    raise TargetError("TARGET must be 'localstack' or 'aws'")


def _localstack(v: _Values) -> TargetSettings:
    endpoint = (v.get("LOCALSTACK_ENDPOINT") or DEFAULT_LOCALSTACK_ENDPOINT).rstrip("/")
    if not _is_loopback_endpoint(endpoint):
        raise TargetError("LOCALSTACK_ENDPOINT must be an http(s) URL on a loopback host (localhost, 127.0.0.0/8, ::1)")
    # Real AWS_* values are deliberately not read in this mode.
    return TargetSettings(target=LOCALSTACK, region=LOCALSTACK_REGION, endpoint=endpoint)


def _aws(v: _Values) -> TargetSettings:
    for name, value in v.items_with_prefix("AWS_ENDPOINT_URL", "LOCALSTACK_"):
        endpointish = name.startswith("AWS_ENDPOINT_URL") or any(t in name for t in ("ENDPOINT", "HOST"))
        if value and endpointish:
            raise TargetError(f"{name} is set: an endpoint override is not allowed with TARGET=aws")
    region = v.get("AWS_REGION")
    if not region:
        raise TargetError("AWS_REGION is not set (required with TARGET=aws)")
    profile = v.get("AWS_PROFILE")
    key, secret, token = v.get("AWS_ACCESS_KEY_ID"), v.get("AWS_SECRET_ACCESS_KEY"), v.get("AWS_SESSION_TOKEN")
    if profile and (key or secret or token):
        raise TargetError("set either AWS_PROFILE or the access key variables with TARGET=aws, not both")
    if not profile:
        if bool(key) != bool(secret):
            raise TargetError("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together")
        if not key:
            raise TargetError("TARGET=aws needs AWS_PROFILE or AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY")
        if token and not key:
            raise TargetError("AWS_SESSION_TOKEN needs the access key variables")
    allowed = parse_allowed_account_ids(v.get("ALLOWED_AWS_ACCOUNT_IDS"))
    return TargetSettings(
        target=AWS,
        region=region,
        profile=profile,
        access_key_id=key,
        secret_access_key=secret,
        session_token=token,
        allowed_account_ids=allowed,
        allow_apply=v.get("ALLOW_AWS_APPLY") == "true",
    )


def terraform_env(settings: TargetSettings, *, path: str | None = None, home: str | None = None) -> TerraformEnv:
    """The COMPLETE environment for a terraform subprocess, built from scratch.

    Only `path` (and, for an aws profile, `home`) come from the caller (typically os.environ's PATH and HOME); no other
    ambient variable is copied, so no stray AWS_* value can reach Terraform.
    """
    env = TerraformEnv()
    if path:
        env["PATH"] = path
    env["TF_VAR_target"] = settings.target
    if settings.target == LOCALSTACK:
        env["AWS_ACCESS_KEY_ID"] = FAKE_ACCESS_KEY
        env["AWS_SECRET_ACCESS_KEY"] = FAKE_SECRET_KEY
        env["AWS_REGION"] = LOCALSTACK_REGION
        env["AWS_DEFAULT_REGION"] = LOCALSTACK_REGION
        env["AWS_ENDPOINT_URL"] = settings.endpoint
        env["AWS_EC2_METADATA_DISABLED"] = "true"
        return env
    env["AWS_REGION"] = settings.region
    env["AWS_DEFAULT_REGION"] = settings.region
    if settings.profile:
        env["AWS_PROFILE"] = settings.profile
        if home:
            env["HOME"] = home  # the shared config and credentials files live under HOME
    else:
        env["AWS_ACCESS_KEY_ID"] = settings.access_key_id
        env["AWS_SECRET_ACCESS_KEY"] = settings.secret_access_key
        if settings.session_token:
            env["AWS_SESSION_TOKEN"] = settings.session_token
    return env
