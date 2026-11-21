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


def load_settings(env_file: str | Path | None = ".env") -> Settings:
    """Read settings from the process environment, filled from `env_file` when it exists.

    Real environment variables win over the file. Raises ConfigError for a missing or invalid value.
    """
    values: dict[str, str | None] = {}
    if env_file is not None and Path(env_file).is_file():
        values.update(dotenv_values(env_file))
    values.update({k: v for k, v in os.environ.items() if k.startswith(("SERVICENOW_", "IG_"))})

    def required(name: str) -> str:
        value = (values.get(name) or "").strip()
        if not value:
            raise ConfigError(f"{name} is not set (see .env.example)")
        return value

    def number(name: str, default: float) -> float:
        raw = (values.get(name) or "").strip()
        if not raw:
            return default
        try:
            parsed = float(raw)
        except ValueError as exc:
            raise ConfigError(f"{name} must be a number") from exc
        if parsed <= 0:
            raise ConfigError(f"{name} must be greater than 0")
        return parsed

    url = required("SERVICENOW_INSTANCE_URL").rstrip("/")
    parsed_url = urlparse(url)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise ConfigError("SERVICENOW_INSTANCE_URL must be an https URL")

    return Settings(
        instance_url=url,
        username=required("SERVICENOW_USERNAME"),
        password=required("SERVICENOW_PASSWORD"),
        poll_interval_seconds=number("IG_POLL_INTERVAL_SECONDS", 30.0),
        http_timeout_seconds=number("IG_HTTP_TIMEOUT_SECONDS", 30.0),
    )
