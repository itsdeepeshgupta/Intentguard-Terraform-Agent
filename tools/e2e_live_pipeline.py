"""The live pipeline for ONE inbound-rule request on the EC2 stack, driven step by step by a person. docs/LIVE_RUN.md has the whole order.

    preflight             read-only: configuration, ServiceNow, the local model, GitHub, AWS identity, the baseline file and work folder
    status RITM           read-only: where the request is (stages, verdict codes, pull request, apply, verify, checks, agent messages)
    advance RITM          after the approval: record it, write the request file into a pull request, plan on the sandbox account FROM the
                          pull request content, run the gate, post the commit status. Dry run unless --apply.
    sync RITM             after a person merged the pull request on GitHub: compare the merged file and head commit, check again, apply the
                          saved plan, verify, close. Dry run unless --apply --i-confirm-sandbox (and ALLOW_AWS_APPLY=true in the environment).
    cleanup-ticket RITM   delete THIS one [IG-TEST] ticket only. Dry run unless --apply. (It never runs the command that deletes all of them.)

It orders, proposes and approves nothing itself: those are `python -m servicenow.live ...` (and the approver's own click). It never merges,
approves or deletes on GitHub. It prints reason codes and fixed sentences only: never a setting, a key, a token, a plan value or ticket text.
Tested on fakes only: **not yet run live.**
"""

from __future__ import annotations

import argparse
import sys
from typing import Callable

import httpx

from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.target import AWS, load_target_settings
from portal import stages as ST

RITM = r"RITM[0-9]{5,9}"


def _line(out: Callable[[str], None], status: str, name: str, note: str = "") -> bool:
    out(f"{status:<5} {name}" + (f": {note}" if note else ""))
    return status != "FAIL"


def preflight(env_file: str, build: Callable[[str], object], out: Callable[[str], None], *, http: httpx.Client | None = None, runner: Callable | None = None, independent: bool = True) -> int:
    """Everything here only reads. A failing line says what to fix, never a value. When the workflow cannot be built (for example the
    baseline file still names the placeholder VPC) the layers that do not need it are still looked at (independent=True)."""
    ok = True
    try:
        target = load_target_settings(env_file)
        ok &= _line(out, "OK", "target settings load", f"TARGET={target.target}, {len(target.allowed_account_ids)} allowed account(s), {len(target.allowed_vpc_ids)} allowed VPC(s), apply allowed={target.allow_apply}")
    except ConfigError as problem:
        out(f"FAIL  target settings load: {problem}")
        return 1
    ok &= _line(out, "OK" if target.target == AWS else "FAIL", "TARGET is aws", "" if target.target == AWS else "set TARGET=aws for the live run")
    wf = None
    try:
        wf = build(env_file)
        ok &= _line(out, "OK", "the portal workflow builds (ServiceNow, GitHub and the EC2 stack configured)", f"stack={'ec2' if getattr(wf, 'stack', None) is not None else 'older module'}")
    except ConfigError as problem:
        ok = False
        out(f"FAIL  the portal workflow builds: {problem}")
    except Exception as problem:  # noqa: BLE001
        ok = False
        out(f"FAIL  the portal workflow builds: {type(problem).__name__} (no detail is shown)")
    if wf is None and not independent:
        return 1
    stack = getattr(wf, "stack", None)
    if stack is not None:
        plans = stack.plans
        ok &= _line(out, "OK", "the baseline file is valid and its VPC is allowed", f"name={plans.name}, group={plans.sg_name}")
        ok &= _line(out, "OK" if plans.baseline_ready() else "WARN", "the baseline exists in the work folder", "" if plans.baseline_ready() else "not yet: run ec2-baseline (plan, then --apply --i-confirm-sandbox)")
        out(f"INFO  requests already applied: {len(plans.applied_files())}")
    try:
        backend = wf.backend if wf is not None else _independent_backend(env_file)
        backend._live.item()  # read-only call: the catalog item
        ok &= _line(out, "OK", "ServiceNow is reachable and the catalog item exists")
    except Exception as problem:  # noqa: BLE001
        ok &= _line(out, "FAIL", "ServiceNow is reachable and the catalog item exists", type(problem).__name__)
    ok &= _ollama(out, http)
    ok &= _github(wf.scm if wf is not None else _independent_scm(env_file), out)
    if target.target == AWS:
        try:
            account = tr.caller_identity(target, **({"runner": runner} if runner else {}))
            ok &= _line(out, "OK", "the AWS caller identity is on ALLOWED_AWS_ACCOUNT_IDS", "(the account id is not printed)" if account else "")
        except ConfigError as problem:
            ok &= _line(out, "FAIL", "the AWS caller identity is on ALLOWED_AWS_ACCOUNT_IDS", str(problem))
    return 0 if ok else 1


def _ollama(out: Callable[[str], None], http: httpx.Client | None) -> bool:
    from portal.factory import DEFAULT_MODEL, DEFAULT_OLLAMA

    try:
        client = http or httpx.Client(timeout=10.0)
        names = [m.get("name", "") for m in client.get(f"{DEFAULT_OLLAMA}/api/tags").json().get("models", [])]
    except Exception:  # noqa: BLE001
        return _line(out, "FAIL", "the local model server answers", f"{DEFAULT_OLLAMA} did not answer: start Ollama")
    present = any(n == DEFAULT_MODEL or n.startswith(DEFAULT_MODEL + ":") for n in names)
    return _line(out, "OK" if present else "FAIL", f"the model {DEFAULT_MODEL} is installed", "" if present else f"run: ollama pull {DEFAULT_MODEL}")


def _independent_backend(env_file: str):
    from portal.backend import PortalLive

    return PortalLive(env_file)


def _independent_scm(env_file: str):
    from portal.scm_github import GithubScm, load_github_settings

    try:
        return GithubScm(load_github_settings(env_file), "vpc-00000000")  # only used for read-only GET calls
    except ConfigError:
        return None


def _github(scm, out: Callable[[str], None]) -> bool:
    if scm is None:
        return _line(out, "FAIL", "GitHub is configured", "set GITHUB_REPO and GITHUB_TOKEN in .env (a fine-grained token for the one repository: Contents, Pull requests and Commit statuses, read and write)")
    if not hasattr(scm, "_call"):
        return _line(out, "SKIP", "GitHub is reachable", "not a GitHub backend")
    try:
        repo = scm._call("GET", scm._base).json()
        branch = str(repo.get("default_branch", ""))
        present = scm._call("GET", f"{scm._base}/contents/environments/sandbox/main.tf", ok=(200, 404), params={"ref": branch}).status_code == 200
    except Exception as problem:  # noqa: BLE001
        return _line(out, "FAIL", "GitHub is reachable with the token", type(problem).__name__)
    ok = _line(out, "OK", "GitHub is reachable with the token", f"default branch {branch}")
    ok &= _line(out, "OK" if present else "FAIL", "the infrastructure repository holds environments/sandbox", "" if present else "push infra-demo/ as the repository root first")
    return ok


def _show(out: Callable[[str], None], results) -> int:
    bad = 0
    for r in results:
        codes = r.data.get("codes") if isinstance(r.data, dict) else None
        out(f"{r.step}: {r.status}: {r.message}" + (f" [{', '.join(codes)}]" if codes else ""))
        bad += r.status in ("blocked", "error", "refused")
    return 1 if bad else 0


def status(wf, number: str, out: Callable[[str], None]) -> int:
    facts = wf.facts(number)
    rec = wf.record(number)
    for stage in ST.stages(facts):
        out(f"  {stage.status:<8} {stage.name}" + (f"  ({stage.note})" if stage.note else ""))
    if rec is None:
        out("no portal record for this ticket yet")
        return 0
    out(f"matches the form: {rec.matches_form}; marked as attack: {rec.attack}; check passed: {rec.passed}; codes: {', '.join(rec.codes) or '-'}")
    if rec.pr:
        out(f"pull request #{rec.pr.get('number')} ({rec.pr_state or 'open'}): {rec.pr.get('url')}  head {str(rec.pr.get('head_sha'))[:12]}  file {rec.pr.get('path')}")
    out(f"applied: {rec.applied}; verified: {rec.verified}; closed: {rec.closed}")
    for name, good in rec.checks:
        out(f"  {'PASS' if good else 'FAIL'}  {name}")
    for _actor, text in rec.activity[-6:]:
        out(f"  agent: {text}")
    return 0


def main(argv: list[str] | None = None, *, build: Callable[[str], object] | None = None, out: Callable[[str], None] = print, http: httpx.Client | None = None, runner: Callable | None = None,
         independent: bool = True) -> int:  # fmt: skip
    parser = argparse.ArgumentParser(prog="python tools/e2e_live_pipeline.py")
    parser.add_argument("--env-file", default=".env")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="read-only checks of every layer")
    for name, text in (("status", "read-only: where the request is"), ("advance", "record, pull request, real plan, gate, commit status (dry run unless --apply)"),
                       ("sync", "after the merge: compare, apply the saved plan, verify, close (dry run unless --apply --i-confirm-sandbox)"),
                       ("cleanup-ticket", "delete this one [IG-TEST] ticket (dry run unless --apply)")):  # fmt: skip
        p = sub.add_parser(name, help=text)
        p.add_argument("number", metavar="RITM")
        if name != "status":
            p.add_argument("--apply", action="store_true")
        if name == "sync":
            p.add_argument("--i-confirm-sandbox", action="store_true", dest="confirmed")
    args = parser.parse_args(argv)
    if build is None:
        from portal.factory import make_workflow

        def build(env_file: str):  # noqa: F811
            return make_workflow(False, env_file=env_file)

    if args.command == "preflight":
        return preflight(args.env_file, build, out, http=http, runner=runner, independent=independent)
    import re

    if not re.fullmatch(RITM, args.number):
        out("refused: not a ticket number")
        return 2
    try:
        wf = build(args.env_file)
    except ConfigError as problem:
        out(f"refused: {problem}")
        return 2
    number = args.number
    if args.command == "status":
        return status(wf, number, out)
    if args.command == "advance":
        if not args.apply:
            out("DRY RUN: advance would record the approval, open the pull request with the request file, plan on the sandbox account from that file, run the gate and post the commit status. Nothing was written. Add --apply.")
            return status(wf, number, out)
        return _show(out, wf.advance(number))
    if args.command == "sync":
        if not (args.apply and args.confirmed):
            pr = wf.scm.status(number) if getattr(wf, "scm", None) is not None else None
            out(f"DRY RUN: sync would apply the saved plan if the pull request is merged and every check still passes. Pull request state: {pr.state if pr else 'none'}. Nothing was changed. Add --apply --i-confirm-sandbox.")
            return status(wf, number, out)
        return _show(out, wf.sync(number))
    if not args.apply:  # cleanup-ticket
        out(f"DRY RUN: would delete the single ticket {number} and its portal record. Nothing was deleted. Add --apply.")
        return 0
    return _show(out, [wf.cleanup(number)])


if __name__ == "__main__":
    sys.exit(main())
