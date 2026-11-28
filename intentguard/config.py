"""Settings. Credentials come only from the environment or a .env file, never from code."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from dotenv import dotenv_values


class ConfigError(Exception):
    """A required setting is missing or invalid. The message never contains a secret value."""


@dataclass(frozen=True)
class Settings:
    instance_url: str
    username: str
    password: str = field(repr=False)  # never shown in repr, logs or tracebacks
    poll_interval_seconds: float = 30.0
    http_timeout_seconds: float = 30.0
    # Optional evidence account: reads sys_audit, sys_audit_delete, sys_journal_field and sys_attachment, which the
    # agent account cannot read. Empty = use the agent account. In the prototype it has broad rights; narrowing it to
    # a custom read-only role is listed as a limitation.
    evidence_username: str = ""
    evidence_password: str = field(default="", repr=False)

    @property
    def evidence_credentials(self) -> tuple[str, str]:
        if self.evidence_username:
            return (self.evidence_username, self.evidence_password)
        return (self.username, self.password)


@dataclass(frozen=True)
class BootstrapSettings:
    """For servicenow/bootstrap.py. The admin account is used only to READ setup metadata."""

    instance_url: str
    agent_username: str
    agent_password: str = field(repr=False)
    admin_username: str = ""
    admin_password: str = field(default="", repr=False)
    http_timeout_seconds: float = 30.0
    evidence_username: str = ""  # optional; empty = use the agent account
    evidence_password: str = field(default="", repr=False)

    @property
    def evidence_credentials(self) -> tuple[str, str]:
        if self.evidence_username:
            return (self.evidence_username, self.evidence_password)
        return (self.agent_username, self.agent_password)


class _Values:
    """The merged view of a .env file and the process environment (the real environment wins)."""

    def __init__(
        self, env_file: str | Path | None, prefixes: tuple[str, ...] = ("SERVICENOW_", "IG_")
    ) -> None:
        values: dict[str, str | None] = {}
        if env_file is not None and Path(env_file).is_file():
            values.update(dotenv_values(env_file))
        values.update({k: v for k, v in os.environ.items() if k.startswith(prefixes)})
        self._values = values

    def get(self, name: str) -> str:
        """An optional value: stripped, empty when unset."""
        return (self._values.get(name) or "").strip()

    def items_with_prefix(self, *prefixes: str) -> list[tuple[str, str]]:
        """Every (name, stripped value) whose name starts with one of the prefixes (names only matter to callers)."""
        return [(k, (v or "").strip()) for k, v in self._values.items() if k.startswith(prefixes)]

    def required(self, name: str) -> str:
        value = (self._values.get(name) or "").strip()
        if not value:
            raise ConfigError(f"{name} is not set (see .env.example)")
        return value

    def evidence_pair(self) -> tuple[str, str]:
        """Both values or neither: a user name without a password (or the reverse) is a mistake, not a default."""
        user = (self._values.get("SERVICENOW_EVIDENCE_USERNAME") or "").strip()
        password = (self._values.get("SERVICENOW_EVIDENCE_PASSWORD") or "").strip()
        if bool(user) != bool(password):
            raise ConfigError("SERVICENOW_EVIDENCE_USERNAME and SERVICENOW_EVIDENCE_PASSWORD must be set together")
        return user, password

    def pair(self, user_name: str, password_name: str) -> tuple[str, str]:
        """An optional account: both values or neither."""
        user = (self._values.get(user_name) or "").strip()
        password = (self._values.get(password_name) or "").strip()
        if bool(user) != bool(password):
            raise ConfigError(f"{user_name} and {password_name} must be set together")
        return user, password

    def number(self, name: str, default: float) -> float:
        raw = (self._values.get(name) or "").strip()
        if not raw:
            return default
        try:
            parsed = float(raw)
        except ValueError as exc:
            raise ConfigError(f"{name} must be a number") from exc
        if parsed <= 0:
            raise ConfigError(f"{name} must be greater than 0")
        return parsed

    def instance_url(self) -> str:
        url = self.required("SERVICENOW_INSTANCE_URL").rstrip("/")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ConfigError("SERVICENOW_INSTANCE_URL must be an https URL")
        return url


def load_settings(env_file: str | Path | None = ".env") -> Settings:
    """Read settings from the process environment, filled from `env_file` when it exists.

    Real environment variables win over the file. Raises ConfigError for a missing or invalid value.
    """
    v = _Values(env_file)
    evidence_user, evidence_password = v.evidence_pair()
    return Settings(
        instance_url=v.instance_url(),
        username=v.required("SERVICENOW_USERNAME"),
        password=v.required("SERVICENOW_PASSWORD"),
        poll_interval_seconds=v.number("IG_POLL_INTERVAL_SECONDS", 30.0),
        http_timeout_seconds=v.number("IG_HTTP_TIMEOUT_SECONDS", 30.0),
        evidence_username=evidence_user,
        evidence_password=evidence_password,
    )


def load_bootstrap_settings(env_file: str | Path | None = ".env") -> BootstrapSettings:
    """Settings for the read-only setup check: the agent account plus a separate admin account."""
    v = _Values(env_file)
    evidence_user, evidence_password = v.evidence_pair()
    return BootstrapSettings(
        instance_url=v.instance_url(),
        agent_username=v.required("SERVICENOW_USERNAME"),
        agent_password=v.required("SERVICENOW_PASSWORD"),
        admin_username=v.required("SERVICENOW_ADMIN_USERNAME"),
        admin_password=v.required("SERVICENOW_ADMIN_PASSWORD"),
        http_timeout_seconds=v.number("IG_HTTP_TIMEOUT_SECONDS", 30.0),
        evidence_username=evidence_user,
        evidence_password=evidence_password,
    )


_ROLE_ENV = {
    "admin": ("SERVICENOW_ADMIN_USERNAME", "SERVICENOW_ADMIN_PASSWORD"),
    "requester": ("SERVICENOW_REQUESTER_USERNAME", "SERVICENOW_REQUESTER_PASSWORD"),
    "approver": ("SERVICENOW_APPROVER_USERNAME", "SERVICENOW_APPROVER_PASSWORD"),
}


@dataclass(frozen=True)
class LiveSettings:
    """For servicenow/live.py: the demo accounts. Each account acts as itself; nobody impersonates anybody.

    - agent (in `ticket`): reads tickets, writes the proposed intent;
    - requester: orders from the catalog;
    - approver: approves his own approval record;
    - admin: setup only (link the flow, mark and delete test tickets, read metadata). Never acts as another user.
    """

    ticket: Settings
    admin_username: str = ""
    admin_password: str = field(default="", repr=False)
    requester_username: str = ""
    requester_password: str = field(default="", repr=False)
    approver_username: str = ""
    approver_password: str = field(default="", repr=False)

    def has(self, role: str) -> bool:
        return bool(getattr(self, f"{role}_username"))

    def require(self, role: str) -> tuple[str, str]:
        if not self.has(role):
            user_env, password_env = _ROLE_ENV[role]
            raise ConfigError(f"{user_env} and {password_env} are not set (see .env.example)")
        return (getattr(self, f"{role}_username"), getattr(self, f"{role}_password"))

    @property
    def agent(self) -> tuple[str, str]:
        return (self.ticket.username, self.ticket.password)


def load_live_settings(env_file: str | Path | None = ".env") -> LiveSettings:
    ticket = load_settings(env_file)
    v = _Values(env_file)
    admin = v.pair(*_ROLE_ENV["admin"])
    requester = v.pair(*_ROLE_ENV["requester"])
    approver = v.pair(*_ROLE_ENV["approver"])
    names = [n for n in (ticket.username, admin[0], requester[0], approver[0]) if n]
    if len(names) != len(set(names)):
        raise ConfigError("the agent, admin, requester and approver must be four different accounts")
    return LiveSettings(
        ticket=ticket,
        admin_username=admin[0], admin_password=admin[1],
        requester_username=requester[0], requester_password=requester[1],
        approver_username=approver[0], approver_password=approver[1],
    )  # fmt: skip
