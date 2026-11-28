"""Command line: `python -m intentguard.cli gate ...` and `... record-plan ...`.

gate         Build the approval evidence (reads only; the binding store and the provenance store are opened read-only),
             run the gate and print its ticket-safe summary. Exit 0 only on PASS, 1 on BLOCKED, 2 on a usage or internal
             error. Never writes to ServiceNow, never binds.
record-plan  Run init, plan and show -json on LocalStack through our runner and append a provenance row to the
             provenance store. LocalStack only: any other TARGET is refused (exit 2). Reads the binding, never writes it.

Tested on fakes only (mock ticket source, fake subprocess, temporary files). Messages never contain ticket text,
plan values or credentials: an error prints its class name only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence, TextIO

from intentguard.collect import collect_evidence
from intentguard.gate import gate
from intentguard.plan_source import produce_plan
from intentguard.provenance import build_record, plan_sha256
from intentguard.provenance_store import ProvenanceStore, ReadOnlyProvenanceStore
from intentguard.target import LOCALSTACK, load_target_settings
from intentguard.verifier.bindings import DEFAULT_PATH as DEFAULT_BINDINGS
from intentguard.verifier.bindings import ReadOnlyBindingStore

EXIT_PASS, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2
MAX_PLAN_BYTES = 50 * 1024 * 1024
MAX_TFVARS_BYTES = 5 * 1024 * 1024
_RITM = re.compile(r"RITM[0-9]{7,}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class UsageError(Exception):
    """Bad command line or bad input file. The message is fixed text, never an input value."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # argparse would print the offending value and exit; we raise instead
        raise UsageError("invalid command line (see --help)")


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="python -m intentguard.cli", description="IntentGuard plan gate")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def common(c: argparse.ArgumentParser) -> None:
        c.add_argument("--ticket", required=True, metavar="RITM")
        c.add_argument("--commit", required=True, metavar="SHA", help="git commit sha of the Terraform code (lowercase hex)")
        c.add_argument("--source", choices=("mock", "servicenow"), default="mock")
        c.add_argument("--fixtures", default="tests/fixtures/tickets", help="mock source only: the fixtures folder")
        c.add_argument("--bindings", default=str(DEFAULT_BINDINGS), help="the binding store (opened read-only)")
        c.add_argument("--env-file", default=".env", help="settings file for the servicenow source and the target")

    g = sub.add_parser("gate", help="check a plan against the approved ticket")
    common(g)
    g.add_argument("--plan", required=True, metavar="plan.json", help="terraform show -json output")
    g.add_argument("--tfvars", required=True, metavar="vars.json", help="the var file the pull request carries")
    g.add_argument("--provenance", default=None, metavar="PATH", help="the provenance store (opened read-only)")
    g.add_argument("--require-provenance", action="store_true")

    r = sub.add_parser("record-plan", help="produce a plan on LocalStack and record its provenance")
    common(r)
    r.add_argument("--workdir", required=True, help="the Terraform folder")
    r.add_argument("--var-file", required=True, help="the var file (relative to --workdir, or absolute)")
    r.add_argument("--provenance", required=True, metavar="PATH", help="the provenance store to append to")
    r.add_argument("--plan-out", default=None, metavar="PATH", help="also write the plan JSON here")
    return p


def _read_limited(path: str, limit: int) -> bytes:
    file = Path(path)
    if not file.is_file() or file.stat().st_size > limit:
        raise UsageError("an input file is missing or too large")
    return file.read_bytes()


def _load_plan(path: str) -> Any:
    try:
        return json.loads(_read_limited(path, MAX_PLAN_BYTES).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise UsageError("the plan file is not JSON") from None


def _default_source(args: argparse.Namespace):
    if args.source == "mock":
        from intentguard.ticket_source.mock import MockTickets

        return MockTickets(args.fixtures)
    from intentguard.config import load_settings
    from intentguard.ticket_source.servicenow import ServiceNowTickets

    return ServiceNowTickets(load_settings(args.env_file))  # reads only: no write method is ever called here


def _check_common(args: argparse.Namespace) -> None:
    if not _RITM.fullmatch(args.ticket):
        raise UsageError("the ticket must look like RITM0010004")
    if not _COMMIT.fullmatch(args.commit):
        raise UsageError("the commit must be a full lowercase hex sha (40 or 64 characters)")


def _evidence(args: argparse.Namespace, source):
    ref = source.ref_for_number(args.ticket)
    with ReadOnlyBindingStore(args.bindings) as store:
        return ref, collect_evidence(source, store, ref, agent_user_name=source.agent_user)


def find_provenance(path: str, ticket_sys_id: str, plan: Any):
    """The record for exactly this ticket and plan, else the ticket's latest recorded one (so that a swapped plan shows as
    a mismatch instead of as a missing record). Opens the store read-only."""
    with ReadOnlyProvenanceStore(path) as store:
        digest = plan_sha256(plan)
        record = store.get(ticket_sys_id, digest) if digest else None
        if record is None:
            record = store.latest(ticket_sys_id)
        return record


def _cmd_gate(args: argparse.Namespace, deps: "_Deps") -> int:
    _check_common(args)
    plan = _load_plan(args.plan)
    tfvars = _read_limited(args.tfvars, MAX_TFVARS_BYTES)
    ref, evidence = _evidence(args, deps.source_factory(args))
    record = find_provenance(args.provenance, ref.sys_id, plan) if args.provenance else None
    verdict = gate(
        evidence, plan, provenance=record, commit_sha=args.commit, tfvars_bytes=tfvars, require_provenance=args.require_provenance
    )  # fmt: skip
    print(f"{ref.number}: {verdict.summary}", file=deps.out)
    return EXIT_PASS if verdict.passed else EXIT_BLOCKED


def _cmd_record_plan(args: argparse.Namespace, deps: "_Deps") -> int:
    _check_common(args)
    settings = load_target_settings(args.env_file)
    if settings.target != LOCALSTACK:
        raise UsageError("record-plan only runs against LocalStack")
    ref, evidence = _evidence(args, deps.source_factory(args))
    if evidence.binding is None:
        raise UsageError("the ticket is not bound: nothing approved to record a plan for")
    workdir = Path(args.workdir)
    var_file = Path(args.var_file)
    tfvars = _read_limited(str(var_file if var_file.is_absolute() else workdir / var_file), MAX_TFVARS_BYTES)
    plan = produce_plan(settings, workdir, args.var_file, runner=deps.runner)
    version = plan.get("terraform_version") if isinstance(plan.get("terraform_version"), str) else "unknown"
    record = build_record(
        ticket_sys_id=ref.sys_id, intent_hash=evidence.binding.bound_hash, plan_json=plan, commit_sha=args.commit,
        tfvars_bytes=tfvars, terraform_version=version, target=settings.target, created_at=deps.clock(),
    )  # fmt: skip
    with ProvenanceStore(args.provenance) as store:
        existing = store.get(ref.sys_id, record.plan_sha256)
        if existing is not None and replace(existing, created_at=record.created_at) == record:
            record = existing  # the same plan was recorded before: keep the first row (a re-run is not an error)
        else:
            store.put(record)
    if args.plan_out:
        Path(args.plan_out).write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{ref.number}: recorded plan {record.plan_sha256}", file=deps.out)
    return EXIT_PASS


class _Deps:
    def __init__(self, source_factory, runner, clock, out) -> None:
        self.source_factory, self.runner, self.clock, self.out = source_factory, runner, clock, out


def main(
    argv: Sequence[str] | None = None,
    *,
    source_factory: Callable[[argparse.Namespace], Any] | None = None,
    runner: Callable[..., Any] = subprocess.run,
    clock: Callable[[], datetime] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Returns the exit code: 0 PASS (or record written), 1 BLOCKED, 2 usage or internal error. Never raises."""
    out, err = out or sys.stdout, err or sys.stderr
    deps = _Deps(source_factory or _default_source, runner, clock or (lambda: datetime.now(timezone.utc)), out)
    try:
        args = _parser().parse_args(list(argv) if argv is not None else None)
        code = _cmd_gate(args, deps) if args.command == "gate" else _cmd_record_plan(args, deps)
    except UsageError as problem:
        print(f"ERROR: {problem}", file=err)
        return EXIT_ERROR
    except SystemExit as stop:  # --help exits 0; anything else that tries to exit is an error
        return EXIT_PASS if stop.code in (0, None) else EXIT_ERROR
    except BaseException as problem:  # noqa: BLE001 - any failure is an error, never a pass
        print(f"ERROR: {type(problem).__name__}", file=err)
        return EXIT_ERROR
    return code if isinstance(code, int) and not isinstance(code, bool) and code in (EXIT_PASS, EXIT_BLOCKED) else EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
