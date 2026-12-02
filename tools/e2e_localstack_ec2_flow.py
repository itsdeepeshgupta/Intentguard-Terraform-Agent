"""Tier B driver: the rule-add flow on LOCALSTACK (sg-only stack) with the REAL ServiceNow and the same portal workflow. docs/LIVE_RUN_LOCALSTACK.md has the order.

    PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py preflight
    PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py status RITM
    PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py run RITM [--apply --i-confirm-localstack]

`run` does, in ONE process: advance (record the approval, plan on LocalStack, gate with provenance, open the pull request), the merge by the in-memory stand-in for the
reviewer (there is no GitHub in this tier: that is the honest difference from tier A), sync (check again, apply the SAVED plan to LocalStack only, verify, close).
Dry run unless --apply AND --i-confirm-localstack. It orders, proposes and approves nothing (servicenow.live does that). The TARGET must be localstack on a loopback endpoint:
real AWS is unreachable from here. Tested on fakes only; **not yet run on LocalStack in this form**.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path
from typing import Callable

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intentguard.config import ConfigError  # noqa: E402
from intentguard.target import LOCALSTACK, load_target_settings  # noqa: E402
from tools.e2e_live_pipeline import RITM, _line, _ollama, _show, status  # noqa: E402

PROVENANCE = "data/provenance_localstack.db"


def preflight(env_file: str, build: Callable[[str], object], out: Callable[[str], None], *, http: httpx.Client | None = None, which: Callable[[str], str | None] = shutil.which) -> int:
    """Read-only. Fixed sentences only: never a setting value."""
    ok = True
    try:
        target = load_target_settings(env_file)
    except ConfigError as problem:
        out(f"FAIL  target settings load: {problem}")
        return 1
    ok &= _line(out, "OK" if target.target == LOCALSTACK else "FAIL", "TARGET is localstack", "" if target.target == LOCALSTACK else "set TARGET=localstack in .env for this tier")
    client = http or httpx.Client(timeout=5.0)
    if target.target != LOCALSTACK:
        _line(out, "SKIP", "LocalStack answers on the loopback endpoint", "not checked: the target is not localstack")
    else:
        try:
            health = client.get(f"{target.endpoint}/_localstack/health")
            ok &= _line(out, "OK" if health.status_code == 200 else "FAIL", "LocalStack answers on the loopback endpoint", "" if health.status_code == 200 else f"HTTP {health.status_code}")
        except Exception:  # noqa: BLE001
            ok &= _line(out, "FAIL", "LocalStack answers on the loopback endpoint", "start it: docker run --rm -p 127.0.0.1:4566:4566 localstack/localstack:4.14.0")
    for tool in ("terraform", "aws"):
        ok &= _line(out, "OK" if which(tool) else "FAIL", f"{tool} is on the PATH")
    try:
        wf = build(env_file)
        wf.backend._live.item()  # read-only: the catalog item
        ok &= _line(out, "OK", "the portal workflow builds and ServiceNow answers (read-only)")
    except Exception as problem:  # noqa: BLE001
        ok &= _line(out, "FAIL", "the portal workflow builds and ServiceNow answers", type(problem).__name__)
    ok &= _ollama(out, http)
    return 0 if ok else 1


def run_flow(wf, number: str, out: Callable[[str], None]) -> int:
    """advance, the stand-in merge, sync: in one process because the pull request stand-in lives in memory."""
    code = _show(out, wf.advance(number))
    rec = wf.record(number)
    if rec is None or rec.pr_state != "open":
        out("stopped: no pull request was opened (the check blocked the change, or the ticket is not ready). Nothing was applied.")
        return 1
    out(_show_one(wf.simulate_merge(number)))
    return _show(out, wf.sync(number)) or code


def _show_one(result) -> str:
    return f"{result.step}: {result.status}: {result.message}"


def main(argv: list[str] | None = None, *, build: Callable | None = None, out: Callable[[str], None] = print, http: httpx.Client | None = None, which: Callable = shutil.which) -> int:
    parser = argparse.ArgumentParser(prog="python tools/e2e_localstack_ec2_flow.py")
    parser.add_argument("--env-file", default=".env")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="read-only checks")
    s = sub.add_parser("status", help="read-only: where the request is")
    s.add_argument("number", metavar="RITM")
    r = sub.add_parser("run", help="advance, stand-in merge, sync, in one process (dry run unless --apply --i-confirm-localstack)")
    r.add_argument("number", metavar="RITM")
    r.add_argument("--apply", action="store_true")
    r.add_argument("--i-confirm-localstack", action="store_true", dest="confirmed")
    args = parser.parse_args(argv)
    if build is None:
        from portal.factory import DEFAULT_MODEL, DEFAULT_OLLAMA
        from portal.localstack_stack import make_localstack_workflow

        def build(env_file: str):  # noqa: F811
            return make_localstack_workflow(env_file, model=DEFAULT_MODEL, ollama_url=DEFAULT_OLLAMA, bindings_path="data/bindings.db", store_path="data/portal.db", provenance_path=PROVENANCE)

    if args.command == "preflight":
        return preflight(args.env_file, build, out, http=http, which=which)
    if not re.fullmatch(RITM, args.number):
        out("refused: not a ticket number")
        return 2
    try:
        wf = build(args.env_file)
    except (ConfigError, ValueError) as problem:
        out(f"refused: {problem}")
        return 2
    if args.command == "status":
        return status(wf, args.number, out)
    if not (args.apply and args.confirmed):
        out("DRY RUN: run would record the approval, plan on LocalStack, gate with provenance, open the pull request (in-memory stand-in), merge it as the stand-in reviewer, check "
            "again, apply the saved plan to LocalStack only, verify and close. Nothing was changed. Add --apply --i-confirm-localstack.")
        return status(wf, args.number, out)
    return run_flow(wf, args.number, out)


if __name__ == "__main__":
    sys.exit(main())
