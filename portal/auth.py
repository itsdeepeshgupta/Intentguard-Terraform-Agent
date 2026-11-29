"""Sign-in. The password is checked by ServiceNow itself (one authenticated read of the user's own record) and is not kept:
only the user name and the role are. The role is taken from the account, never chosen: the demo accounts named in the
settings file map to employee (requester), manager (approver) and admin. Any other account is refused.

Limit, stated plainly: this is demo-grade sign-in on a local Streamlit app. It is not multi-user hardened and a real
deployment should use ServiceNow single sign-on instead of passwords.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

ROLES = ("employee", "manager", "admin")
DRY_USERS = {"anita.verma": "employee", "ravi.sharma": "manager", "admin": "admin"}
DRY_PASSWORD = "demo"  # credential-scan: allow (the documented Dry mode demo password, not a secret)


class AuthError(Exception):
    """Sign-in failed. The message is fixed text: it never says which part was wrong."""


@dataclass(frozen=True)
class User:
    username: str
    role: str


def authenticate(username: str, password: str, *, env_file: str = ".env", dry: bool = False, transport: httpx.BaseTransport | None = None) -> User:
    if not isinstance(username, str) or not isinstance(password, str) or not username.strip() or not password:
        raise AuthError("sign-in failed")
    username = username.strip()
    if dry:
        if DRY_USERS.get(username) is None or password != DRY_PASSWORD:
            raise AuthError("sign-in failed")
        return User(username, DRY_USERS[username])
    from intentguard.config import ConfigError, load_live_settings

    try:
        settings = load_live_settings(env_file)
    except ConfigError:
        raise AuthError("the portal is not configured (see the settings file)") from None
    roles = {settings.requester_username: "employee", settings.approver_username: "manager", settings.admin_username: "admin"}
    role = roles.get(username)
    if not role or username == "":
        raise AuthError("sign-in failed")  # not a demo account: the same message as a wrong password
    try:
        with httpx.Client(timeout=10.0, transport=transport, follow_redirects=False) as client:
            response = client.get(f"{settings.ticket.instance_url}/api/now/table/sys_user", params={"sysparm_query": f"user_name={username}", "sysparm_limit": 2, "sysparm_fields": "user_name"}, auth=(username, password))
    except httpx.HTTPError:
        raise AuthError("ServiceNow could not be reached") from None
    if response.status_code != 200:
        raise AuthError("sign-in failed")
    try:
        rows = response.json()["result"]
    except (ValueError, KeyError, TypeError):
        raise AuthError("sign-in failed") from None
    if not any(isinstance(r, dict) and r.get("user_name") == username for r in rows):
        raise AuthError("sign-in failed")
    return User(username, role)
