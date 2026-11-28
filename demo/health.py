"""The sidebar status lights. Each check is read-only, bounded by a short timeout, and never raises."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx


@dataclass(frozen=True)
class Light:
    name: str
    ok: bool
    detail: str


def check_ollama(url: str, model: str, transport: httpx.BaseTransport | None = None) -> Light:
    try:
        with httpx.Client(timeout=3.0, transport=transport) as client:
            names = [m.get("name", "") for m in client.get(f"{url.rstrip('/')}/api/tags").json().get("models", [])]
    except (httpx.HTTPError, ValueError, AttributeError):
        return Light("Ollama", False, "not reachable (start it with `ollama serve`)")
    if any(n == model or n.split(":")[0] == model for n in names):
        return Light("Ollama", True, f"model {model} is pulled")
    return Light("Ollama", False, f"model {model} is not pulled (`ollama pull {model}`)")


def check_localstack(url: str, transport: httpx.BaseTransport | None = None) -> Light:
    try:
        with httpx.Client(timeout=3.0, transport=transport) as client:
            services = client.get(f"{url.rstrip('/')}/_localstack/health").json().get("services", {})
    except (httpx.HTTPError, ValueError, AttributeError):
        return Light("LocalStack", False, "not reachable (start the container)")
    ready = [k for k in ("ec2", "s3", "iam", "sts") if services.get(k) in ("available", "running")]
    return Light("LocalStack", len(ready) == 4, "healthy" if len(ready) == 4 else f"only {', '.join(ready) or 'no services'} ready")


def check_servicenow(env_file: str, transport: httpx.BaseTransport | None = None) -> Light:
    """Reachable and the agent account can read: one GET of one user row. Credentials come from the env file and are never shown."""
    from intentguard.config import ConfigError, load_settings

    if not Path(env_file).is_file():
        return Light("ServiceNow", False, "no .env file (see .env.example)")
    try:
        settings = load_settings(env_file)
    except ConfigError:
        return Light("ServiceNow", False, "settings are incomplete (see .env.example)")
    try:
        with httpx.Client(timeout=8.0, transport=transport, follow_redirects=False) as client:
            response = client.get(f"{settings.instance_url}/api/now/table/sys_user", params={"sysparm_limit": 1, "sysparm_fields": "sys_id"}, auth=(settings.username, settings.password))
    except httpx.HTTPError:
        return Light("ServiceNow", False, "not reachable (the instance may be hibernating: open it in a browser to wake it)")
    if response.status_code == 200:
        return Light("ServiceNow", True, "reachable, the agent account can read")
    return Light("ServiceNow", False, f"answered HTTP {response.status_code}")


def check_binding_store(path: str | Path) -> Light:
    from intentguard.verifier.bindings import BindingError, ReadOnlyBindingStore

    p = Path(path)
    if not p.is_file():
        return Light("Binding store", True, "no store yet (it is created on the first bind)")
    try:
        with ReadOnlyBindingStore(p):
            pass
    except (BindingError, OSError):
        return Light("Binding store", False, "the store failed its integrity check")
    return Light("Binding store", True, "present and intact")
