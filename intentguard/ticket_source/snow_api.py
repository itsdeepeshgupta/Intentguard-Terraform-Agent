"""Thin helpers for the ServiceNow Table API, shared by servicenow/bootstrap.py and ServiceNowTickets.

Nothing here knows about tickets. Messages in ApiProblem never contain credentials or response bodies beyond the
instance's short error message.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx


class ApiProblem(Exception):
    """A request failed. The message is safe to print: it never contains credentials."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind  # network | auth | forbidden | not_found | http | not_json


class HttpGet(Protocol):
    def get(self, path: str, *, auth: tuple[str, str], params: dict | None = None) -> httpx.Response: ...


@dataclass
class Page:
    rows: list[dict]
    total: int | None  # X-Total-Count, when the instance sends it


def error_text(response: httpx.Response) -> str:
    try:
        message = response.json().get("error", {}).get("message", "")
    except ValueError:
        message = ""
    return " ".join(str(message).split())[:120]


def table_get(
    client: HttpGet,
    table: str,
    auth: tuple[str, str],
    *,
    query: str | None = None,
    fields: str | None = None,
    limit: int = 100,
    offset: int = 0,
    sys_id: str | None = None,
    display_value: str = "false",
) -> Page:
    params = {"sysparm_limit": str(limit), "sysparm_display_value": display_value, "sysparm_exclude_reference_link": "true"}
    if offset:
        params["sysparm_offset"] = str(offset)
    if query:
        params["sysparm_query"] = query
    if fields:
        params["sysparm_fields"] = fields
    path = f"/api/now/table/{table}" + (f"/{sys_id}" if sys_id else "")
    response = client.get(path, auth=auth, params=params)

    if response.status_code == 401:
        raise ApiProblem("auth", "authentication failed (401): wrong user name or password")
    if response.status_code == 403:
        raise ApiProblem("forbidden", f"access denied (403) on table {table}")
    if response.status_code == 404:
        raise ApiProblem("not_found", f"not found (404) on table {table}")
    if response.status_code >= 400:
        text = error_text(response)
        raise ApiProblem("http", f"HTTP {response.status_code} on table {table}" + (f": {text}" if text else ""))
    if "json" not in response.headers.get("content-type", "").lower():
        raise ApiProblem("not_json", "the instance did not answer with JSON: it may be hibernating (open it in a browser and wait)")  # fmt: skip
    try:
        result = response.json()["result"]
    except (ValueError, KeyError, TypeError):
        raise ApiProblem("not_json", "unexpected response shape (no 'result')") from None
    rows = [result] if isinstance(result, dict) else list(result)
    total = response.headers.get("X-Total-Count")
    return Page(rows, int(total) if total and total.isdigit() else None)


def q(value: str) -> str:
    """A value for an encoded query. '^', ',' and newlines would change the query, so they are refused."""
    if not isinstance(value, str) or any(c in value for c in "^,\n\r"):
        raise ValueError("value contains characters that are not allowed in a query")
    return value
