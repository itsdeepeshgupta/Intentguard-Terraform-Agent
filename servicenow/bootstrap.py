"""ServiceNow setup check for IntentGuard.  Usage:  python -m servicenow.bootstrap --check

READ-ONLY. This script only sends GET requests to /api/now/table/..., it never writes, and it never turns
auditing on. (A client guard rejects any other method or path, and a test pins that.) Passwords are never
printed. Exit code: 0 all checks passed, 1 at least one check failed, 2 configuration problem.

Three accounts are used, all from .env:
  - the admin account reads setup metadata (dictionary, choices, roles, audit) that the agent must not read;
  - the agent account is probed the way the adapter will use it (authentication, read access);
  - the evidence account (optional, defaults to the agent) is probed on the audit, journal and attachment tables.
"""

from __future__ import annotations

import argparse
import sys
from http.cookiejar import CookieJar
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable

import httpx

from intentguard.config import BootstrapSettings, ConfigError, load_bootstrap_settings
from intentguard.ticket_source.snow_api import ApiProblem, Page, q, table_get  # noqa: F401  (re-exported)
from intentguard.ticket_source.states import RitmState

DEFAULT_CATALOG_ITEM = "Open Inbound Port"
OPTIONAL_ENV = ("SERVICENOW_EVIDENCE_USERNAME", "SERVICENOW_EVIDENCE_PASSWORD")  # default: the agent
REQUIRED_ENV = (
    "SERVICENOW_INSTANCE_URL",
    "SERVICENOW_USERNAME",
    "SERVICENOW_PASSWORD",
    "SERVICENOW_ADMIN_USERNAME",
    "SERVICENOW_ADMIN_PASSWORD",
)

# field -> (minimum max_length, why)
CUSTOM_FIELDS = {
    "u_proposed_intent": (4000, "holds the canonical intent JSON (up to 5 items)"),
    "u_intent_hash": (64, "holds a SHA-256 hex digest"),
    "u_ig_state": (10, "holds one of the six IntentGuard states"),
}
STRING_TYPES = {"string", "string_full_utf8"}

# Roles the agent account must NOT have. approver_user would let it approve; the rest are broad powers.
FORBIDDEN_ROLES = {"admin", "security_admin", "approver_user", "approval_admin", "user_admin", "impersonator"}

AUDITED_TABLES = ("sc_req_item", "sc_item_option", "sysapproval_approver")
AUDITED_FIELDS = ("u_proposed_intent", "u_intent_hash", "u_ig_state")
# `state` is only the coarse display mapping (u_ig_state is the source of truth), so audit off there is a warning.
WARN_ONLY_AUDITED_FIELDS = ("state",)

# Tables the adapter reads as the agent account.
AGENT_READ_TABLES = (
    "sc_req_item", "sc_request", "sc_item_option", "sc_item_option_mtom", "item_option_new", "sc_cat_item",
    "sys_user_group", "sysapproval_approver", "sys_user",
)
# Tables holding the "changed after approval" evidence. The agent account cannot read them (it gets 404), so
# they are read with the evidence account.
EVIDENCE_READ_TABLES = ("sys_journal_field", "sys_attachment", "sys_audit", "sys_audit_delete")

# Only the variable types I am sure about; anything else is shown as "type N".
VARIABLE_TYPES = {
    "1": "yes/no", "2": "multi-line text", "3": "multiple choice", "5": "select box", "6": "single-line text",
    "7": "checkbox", "8": "reference", "9": "date", "10": "date/time", "16": "wide single-line text",
    "18": "lookup select box", "21": "list collector", "22": "lookup multiple choice",
}  # fmt: skip


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"  # reported, never changes the exit code
    FAIL = "FAIL"
    SKIP = "SKIP"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str = ""


# ----- Read-only HTTP client -----


def _guard(request: httpx.Request) -> None:
    if request.method != "GET" or not request.url.path.startswith("/api/now/table/"):
        raise RuntimeError("bootstrap --check is read-only: only GET /api/now/table/... is allowed")


class ReadOnlyClient:
    """Wraps httpx so that nothing but a GET on the Table API can ever leave this process."""

    def __init__(self, base_url: str, timeout: float, transport: httpx.BaseTransport | None = None) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            headers={"Accept": "application/json"},
            event_hooks={"request": [_guard]},
        )

    def get(self, path: str, *, auth: tuple[str, str], params: dict | None = None) -> httpx.Response:
        # ServiceNow answers a Basic-auth request with a session cookie and then lets that cookie win over the
        # credentials of the next request. Without this the admin, agent and evidence calls would all silently
        # act as whichever account authenticated first.
        self._client.cookies.clear()
        try:
            return self._client.get(path, auth=auth, params=params)
        except httpx.TimeoutException:
            raise ApiProblem("network", "request timed out") from None
        except httpx.HTTPError as exc:
            raise ApiProblem("network", f"could not reach the instance ({type(exc).__name__})") from None


# ----- Context -----


@dataclass
class Ctx:
    client: ReadOnlyClient
    settings: BootstrapSettings = field(repr=False)
    catalog_items: list[str]
    expect_variables: set[str] | None

    @property
    def admin(self) -> tuple[str, str]:
        return (self.settings.admin_username, self.settings.admin_password)

    @property
    def agent(self) -> tuple[str, str]:
        return (self.settings.agent_username, self.settings.agent_password)

    @property
    def evidence(self) -> tuple[str, str]:
        return self.settings.evidence_credentials


def _pass(name: str, detail: str = "") -> Check:
    return Check(name, Status.PASS, detail)


def _fail(name: str, detail: str) -> Check:
    return Check(name, Status.FAIL, detail)


# ----- Checks -----


def check_admin_connection(ctx: Ctx) -> Check:
    name = "connection and admin authentication"
    try:
        table_get(ctx.client, "sys_user", ctx.admin, fields="sys_id", limit=1)
    except ApiProblem as problem:
        return _fail(name, str(problem))
    return _pass(name, "instance reachable, admin account authenticated and can read sys_user")


def check_agent_authentication(ctx: Ctx) -> Check:
    name = "agent account authentication"
    try:
        table_get(ctx.client, "sc_req_item", ctx.agent, fields="sys_id", limit=1)
    except ApiProblem as problem:
        return _fail(name, str(problem))
    return _pass(name, f"{ctx.settings.agent_username} authenticated and can read sc_req_item")


def check_agent_roles(ctx: Ctx) -> Check:
    name = "agent account roles"
    user = ctx.settings.agent_username
    users = table_get(ctx.client, "sys_user", ctx.admin, query=f"user_name={q(user)}",
                      fields="sys_id,user_name,active,locked_out", limit=2).rows  # fmt: skip
    if len(users) != 1:
        return _fail(name, f"expected exactly one user named {user}, found {len(users)}")
    account = users[0]
    problems = []
    if str(account.get("active")).lower() != "true":
        problems.append("account is not active")
    if str(account.get("locked_out")).lower() == "true":
        problems.append("account is locked out")
    rows = table_get(ctx.client, "sys_user_has_role", ctx.admin, query=f"user={q(account['sys_id'])}",
                     fields="role.name,inherited", limit=500).rows  # fmt: skip
    roles = sorted({str(r.get("role.name", "")) for r in rows if r.get("role.name")})
    forbidden = sorted(set(roles) & FORBIDDEN_ROLES)
    if forbidden:
        problems.append("has forbidden role(s): " + ", ".join(forbidden))
    if not roles:
        problems.append("has no roles at all, so it cannot work with tickets")
    shown = ", ".join(roles) if roles else "none"
    if problems:
        return _fail(name, "; ".join(problems) + f". Roles found: {shown}")
    return _pass(name, f"roles: {shown}. None forbidden. Confirm this is the minimal set the agent needs.")


def check_table_exists(ctx: Ctx) -> Check:
    name = "table sc_req_item exists"
    rows = table_get(ctx.client, "sys_db_object", ctx.admin, query="name=sc_req_item",
                     fields="name,label,super_class.name", limit=2).rows  # fmt: skip
    if len(rows) != 1:
        return _fail(name, f"found {len(rows)} table definitions named sc_req_item")
    parent = rows[0].get("super_class.name") or "no parent"
    return _pass(name, f"label '{rows[0].get('label', '')}', extends {parent}")


def check_catalog_item(ctx: Ctx, item_name: str) -> Check:
    name = f"catalog item '{item_name}' and its variables"
    items = table_get(ctx.client, "sc_cat_item", ctx.admin, query=f"name={q(item_name)}",
                      fields="sys_id,name,active", limit=3).rows  # fmt: skip
    if len(items) == 0:
        return _fail(name, "no catalog item with this exact name")
    if len(items) > 1:
        return _fail(name, f"{len(items)} catalog items share this name; it must be unique")
    item = items[0]
    problems = []
    if str(item.get("active")).lower() != "true":
        problems.append("catalog item is not active")

    sets = table_get(ctx.client, "io_set_item", ctx.admin, query=f"sc_cat_item={q(item['sys_id'])}",
                     fields="variable_set", limit=100).rows  # fmt: skip
    set_ids = sorted({str(s["variable_set"]) for s in sets if s.get("variable_set")})
    query = f"cat_item={item['sys_id']}"
    if set_ids:
        query += "^ORvariable_setIN" + ",".join(set_ids)
    variables = table_get(ctx.client, "item_option_new", ctx.admin, query=query,
                          fields="name,question_text,type,mandatory,active", limit=200).rows  # fmt: skip
    live = [v for v in variables if v.get("name") and str(v.get("active")).lower() == "true"]
    names = {str(v["name"]) for v in live}
    lines = [
        f"  {v['name']}  ({VARIABLE_TYPES.get(str(v.get('type')), 'type ' + str(v.get('type')))}"
        f"{', required' if str(v.get('mandatory')).lower() == 'true' else ''})"
        for v in sorted(live, key=lambda v: str(v["name"]))
    ]
    if not live:
        problems.append("no active variables")
    expected = ctx.expect_variables
    note = ""
    if expected is None:
        note = "variable names NOT compared (no --expect-variables given)"
    else:
        missing, extra = sorted(expected - names), sorted(names - expected)
        if missing:
            problems.append("missing variable(s): " + ", ".join(missing))
        note = "extra variables not in --expect-variables: " + ", ".join(extra) if extra else "variable names match"
    via_sets = f", {len(set_ids)} variable set(s)" if set_ids else ""
    detail = f"{len(live)} active variable(s){via_sets}; {note}\n" + "\n".join(lines)
    if problems:
        return _fail(name, "; ".join(problems) + "\n" + detail)
    return _pass(name, detail)


def check_custom_fields(ctx: Ctx) -> list[Check]:
    wanted = ",".join(CUSTOM_FIELDS)
    rows = table_get(ctx.client, "sys_dictionary", ctx.admin, query=f"name=sc_req_item^elementIN{wanted}",
                     fields="element,internal_type,max_length,active", limit=20).rows  # fmt: skip
    by_name = {str(r.get("element")): r for r in rows}
    results = []
    for element, (minimum, why) in CUSTOM_FIELDS.items():
        name = f"custom field {element}"
        row = by_name.get(element)
        if row is None:
            results.append(_fail(name, f"not defined on sc_req_item ({why})"))
            continue
        problems = []
        kind = str(row.get("internal_type"))
        length = int(row["max_length"]) if str(row.get("max_length", "")).isdigit() else 0
        if str(row.get("active")).lower() != "true":
            problems.append("field is not active")
        if kind not in STRING_TYPES:
            problems.append(f"type is '{kind}', expected one of {sorted(STRING_TYPES)}")
        if length < minimum:
            problems.append(f"max length is {length}, needs at least {minimum} ({why})")
        detail = f"type {kind}, max length {length}"
        results.append(_fail(name, "; ".join(problems) + f" ({detail})") if problems else _pass(name, detail))
    return results


def check_state_choices(ctx: Ctx) -> Check:
    name = "RITM state choice values"
    source = "sc_req_item"
    rows = table_get(ctx.client, "sys_choice", ctx.admin, query="name=sc_req_item^element=state^inactive=false",
                     fields="value,label", limit=50).rows  # fmt: skip
    if not rows:  # the choices are usually inherited from the parent table
        source = "task"
        rows = table_get(ctx.client, "sys_choice", ctx.admin, query="name=task^element=state^inactive=false",
                         fields="value,label", limit=50).rows  # fmt: skip
    found = {}
    for row in rows:
        found.setdefault(str(row.get("value")), str(row.get("label", "")))
    needed = {str(int(s)): s.name for s in (RitmState.OPEN, RitmState.WORK_IN_PROGRESS, RitmState.PENDING,
                                            RitmState.CLOSED_COMPLETE, RitmState.CLOSED_INCOMPLETE)}  # fmt: skip
    shown = ", ".join(f"{v}={found[v]}" for v in sorted(found, key=lambda x: int(x) if x.lstrip('-').isdigit() else 0))
    missing = sorted(set(needed) - set(found), key=int)
    if not found:
        return _fail(name, "no active state choices found on sc_req_item or task")
    if missing:
        return _fail(name, "missing value(s) the state mapping uses: "
                     + ", ".join(f"{v} ({needed[v]})" for v in missing) + f". Found (from {source}): {shown}")  # fmt: skip
    return _pass(name, f"all mapped values present (from {source}): {shown}")


def _truthy(value) -> bool:
    return str(value).lower() == "true"


def _audit_evidence(ctx: Ctx, table: str) -> str:
    try:
        page = table_get(ctx.client, "sys_audit", ctx.admin, query=f"tablename={q(table)}", fields="sys_id", limit=1)
    except ApiProblem as problem:
        return f"evidence unavailable ({problem})"
    if page.total is None:
        return "sys_audit evidence: count not reported"
    if page.total == 0:
        return "no sys_audit rows yet (flag is on, but nothing confirms it works)"
    return f"{page.total} sys_audit row(s) exist for this table"


def check_audit(ctx: Ctx) -> list[Check]:
    results = []
    for table in AUDITED_TABLES:
        name = f"audit flag on table {table}"
        rows = table_get(ctx.client, "sys_dictionary", ctx.admin, query=f"name={q(table)}^elementISEMPTY",
                         fields="name,audit", limit=3).rows  # fmt: skip
        if not rows:
            results.append(_fail(name, "no table-level dictionary entry found"))
        elif not _truthy(rows[0].get("audit")):
            results.append(_fail(name, "audit is OFF. Not changed: this script never enables auditing"))
        else:
            results.append(_pass(name, "audit is on; " + _audit_evidence(ctx, table)))

    all_fields = AUDITED_FIELDS + WARN_ONLY_AUDITED_FIELDS
    names = ",".join(all_fields)
    rows = table_get(ctx.client, "sys_dictionary", ctx.admin, query=f"nameINsc_req_item,task^elementIN{names}",
                     fields="name,element,audit", limit=20).rows  # fmt: skip
    chosen: dict[str, dict] = {}
    for row in rows:  # prefer the sc_req_item entry, fall back to the one on task
        element = str(row.get("element"))
        if element not in chosen or row.get("name") == "sc_req_item":
            chosen[element] = row

    name = "audit flag on the fields the design depends on"
    off = [f for f in AUDITED_FIELDS if f in chosen and not _truthy(chosen[f].get("audit"))]
    missing = [f for f in AUDITED_FIELDS if f not in chosen]
    if missing or off:
        parts = []
        if missing:
            parts.append("no dictionary entry for: " + ", ".join(missing))
        if off:
            parts.append("audit OFF for: " + ", ".join(off))
        results.append(_fail(name, "; ".join(parts)))
    else:
        results.append(_pass(name, "audit on for " + ", ".join(AUDITED_FIELDS)))

    name = "audit flag on field state (warning only)"
    for field_name in WARN_ONLY_AUDITED_FIELDS:
        row = chosen.get(field_name)
        if row is None:
            results.append(Check(name, Status.WARN, f"no sys_dictionary entry for {field_name} on sc_req_item or on task"))
            continue
        # Say WHICH row decided: the entry on sc_req_item wins over the one inherited from task, and the flag read here
        # is the dictionary's, which can differ from what the audit trail actually records.
        decided_by = f"decided by the sys_dictionary row on table {row.get('name')}"
        if not _truthy(row.get("audit")):
            results.append(Check(name, Status.WARN, f"audit is OFF for {field_name} ({decided_by}). Not required: u_ig_state is the "
                                 "source of truth and the RITM state is only its display mapping."))  # fmt: skip
        else:
            results.append(_pass(name, f"audit on for {field_name} ({decided_by})"))
    return results


def _probe_read_access(ctx: Ctx, tables: tuple[str, ...], auth: tuple[str, str], label: str, remedy: str) -> list[Check]:
    """For each table: take a record the admin can see and try to read it with `auth`."""
    results = []
    for table in tables:
        name = f"{label} can read {table}"
        try:
            sample = table_get(ctx.client, table, ctx.admin, query="ORDERBYDESCsys_created_on", fields="sys_id", limit=1).rows  # fmt: skip
        except ApiProblem as problem:
            results.append(Check(name, Status.SKIP, f"admin could not list the table ({problem})"))
            continue
        if not sample:
            results.append(Check(name, Status.SKIP, "table is empty, nothing to probe yet"))
            continue
        try:
            table_get(ctx.client, table, auth, fields="sys_id", sys_id=str(sample[0]["sys_id"]), limit=1)
        except ApiProblem as problem:
            results.append(_fail(name, f"{problem}. {remedy}"))
        else:
            results.append(_pass(name, "a record the admin can see is readable by this account"))
    return results


def check_agent_read_access(ctx: Ctx) -> list[Check]:
    return _probe_read_access(ctx, AGENT_READ_TABLES, ctx.agent, "agent",
                              "The adapter reads this table as the agent account.")  # fmt: skip


def check_evidence_read_access(ctx: Ctx) -> list[Check]:
    who = ctx.settings.evidence_username or f"{ctx.settings.agent_username} (no evidence account set)"
    name = "evidence account authentication"
    try:  # a clear authentication result first, so a wrong password is not reported as four 401s
        table_get(ctx.client, "sys_user", ctx.evidence, fields="sys_id", limit=1)
    except ApiProblem as problem:
        if problem.kind == "auth":
            return [_fail(name, f"{who}: {problem}")]
    results = [_pass(name, f"{who} authenticated")]
    results += _probe_read_access(
        ctx, EVIDENCE_READ_TABLES, ctx.evidence, "evidence account",
        "Give the evidence account read access to this table (SERVICENOW_EVIDENCE_USERNAME), "
        "or the 'changed after approval' check cannot run.")  # fmt: skip
    return results


# ----- Runner -----


def _safely(name: str, run: Callable[[], Check | list[Check]]) -> list[Check]:
    try:
        result = run()
    except ApiProblem as problem:
        return [_fail(name, str(problem))]
    except ValueError as problem:  # q() refused a value
        return [_fail(name, str(problem))]
    return result if isinstance(result, list) else [result]


def run_checks(ctx: Ctx) -> list[Check]:
    results = _safely("connection and admin authentication", lambda: check_admin_connection(ctx))
    if results[0].status is Status.FAIL:
        reason = "skipped: the admin connection check failed"
        later = ["agent account authentication", "agent account roles", "table sc_req_item exists",
                 *[f"catalog item '{c}' and its variables" for c in ctx.catalog_items],
                 *[f"custom field {f}" for f in CUSTOM_FIELDS], "RITM state choice values",
                 *[f"audit flag on table {t}" for t in AUDITED_TABLES], "audit flag on the fields the design depends on",
                 "audit flag on field state (warning only)", *[f"agent can read {t}" for t in AGENT_READ_TABLES],
                 "evidence account authentication",
                 *[f"evidence account can read {t}" for t in EVIDENCE_READ_TABLES]]  # fmt: skip
        return results + [Check(n, Status.SKIP, reason) for n in later]

    agent = _safely("agent account authentication", lambda: check_agent_authentication(ctx))
    results += agent
    results += _safely("agent account roles", lambda: check_agent_roles(ctx))
    results += _safely("table sc_req_item exists", lambda: check_table_exists(ctx))
    for item in ctx.catalog_items:
        results += _safely(f"catalog item '{item}' and its variables", lambda i=item: check_catalog_item(ctx, i))
    results += _safely("custom fields", lambda: check_custom_fields(ctx))
    results += _safely("RITM state choice values", lambda: check_state_choices(ctx))
    results += _safely("audit", lambda: check_audit(ctx))
    if agent[0].status is Status.PASS:
        results += _safely("agent read access", lambda: check_agent_read_access(ctx))
    else:
        results += [Check(f"agent can read {t}", Status.SKIP, "skipped: agent authentication failed")
                    for t in AGENT_READ_TABLES]  # fmt: skip
    results += _safely("evidence account", lambda: check_evidence_read_access(ctx))
    return results


def format_report(results: list[Check]) -> str:
    lines = []
    for check in results:
        lines.append(f"[{check.status.value}] {check.name}")
        for part in check.detail.splitlines():
            lines.append(f"       {part}" if part.strip() else "")
    counts = {s: sum(1 for c in results if c.status is s) for s in Status}
    lines.append("")
    lines.append(f"{counts[Status.PASS]} passed, {counts[Status.FAIL]} failed, "
                 f"{counts[Status.WARN]} warning(s), {counts[Status.SKIP]} skipped")
    return "\n".join(lines)


def exit_code(results: list[Check]) -> int:
    return 1 if any(c.status is Status.FAIL for c in results) else 0


# ----- Command line -----


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m servicenow.bootstrap",
        description="Read-only check of the ServiceNow setup. It never writes and never enables auditing.",
    )
    parser.add_argument("--check", action="store_true", help="run the read-only checks (the only mode that exists)")
    parser.add_argument("--env-file", default=".env", help="path to the .env file (default: .env)")
    parser.add_argument("--catalog-item", action="append", dest="catalog_items", metavar="NAME",
                        help=f"catalog item to check (repeatable; default: {DEFAULT_CATALOG_ITEM})")  # fmt: skip
    parser.add_argument("--expect-variables", metavar="A,B,C",
                        help="exact variable names the catalog item must have (compared when given)")  # fmt: skip
    return parser


def missing_env_message(env_file: str) -> str:
    return (
        f"No .env file found at {env_file}. Copy .env.example to .env and set exactly these variables:\n"
        + "\n".join(f"  {name}=" for name in REQUIRED_ENV)
        + "\n(Nothing is guessed. Passwords are never printed.)"
    )


def main(argv: list[str] | None = None, *, transport: httpx.BaseTransport | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("--check is required (no write mode exists yet)")

    if not Path(args.env_file).is_file():
        print(missing_env_message(args.env_file), file=sys.stderr)
        return 2
    try:
        settings = load_bootstrap_settings(args.env_file)
    except ConfigError as problem:
        print(f"Configuration problem: {problem}", file=sys.stderr)
        return 2

    expected = {v.strip() for v in args.expect_variables.split(",") if v.strip()} if args.expect_variables else None
    ctx = Ctx(
        client=ReadOnlyClient(settings.instance_url, settings.http_timeout_seconds, transport),
        settings=settings,
        catalog_items=args.catalog_items or [DEFAULT_CATALOG_ITEM],
        expect_variables=expected,
    )
    print(f"IntentGuard ServiceNow setup check (read-only)\ninstance: {settings.instance_url}\n")
    results = run_checks(ctx)
    print(format_report(results))
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
