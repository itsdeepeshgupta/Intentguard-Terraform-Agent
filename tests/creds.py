"""Test credentials, generated at run time so that no credential-shaped literal is written in the source.

Every value is random per test run. Use these instead of typing a password, key or token into a test (the scan in
tests/unit/test_no_credential_literals.py fails on a credential-shaped literal). Obvious placeholders such as "test" may
still be written as they are.
"""

from __future__ import annotations

import secrets


def make_password(label: str = "pw") -> str:
    return f"{label}-{secrets.token_urlsafe(12)}"


def make_aws_key_id() -> str:
    """Shaped like an AWS access key id (AKIA plus 16 capitals and digits), but random and valid nowhere."""
    return "AKIA" + secrets.token_hex(8).upper()


def make_secret_key() -> str:
    return secrets.token_urlsafe(30)


def make_token() -> str:
    return secrets.token_urlsafe(40)


def ambient_value(label: str = "ambient") -> str:
    """A stand-in for a value that happens to sit in the process environment and must never be passed on."""
    return f"{label}-{secrets.token_urlsafe(9)}"
