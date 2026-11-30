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
import re
import sys
from pathlib import Path
from typing import Callable

import httpx

from intentguard import terraform_runner as tr
from intentguard.config import ConfigError
from intentguard.target import AWS, load_target_settings
from portal import stages as ST

RITM = r"RITM[0-9]{5,9}"
LAST_RITM = Path("data") / "last_ritm.txt"
PY = ".venv/bin/python"
TOOL = "PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py"


def _line(out: Callable[[str], None], status: str, name: str, note: str = "") -> bool:
    out(f"{status:<5} {name}" + (f": {note}" if note else ""))
    return status != "FAIL"


def preflight(env_file: str, build: Callable[[str], object], out: Callable[[str], None], *, http: httpx.Client | None = None, runner: Callable | None = None, independent: bool = True,
              github_http: httpx.Client | None = None) -> int:  # fmt: skip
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
    if target.allow_apply:  # preflight never applies anything: a true switch is only a risk left lying around
        _line(out, "WARN", "ALLOW_AWS_APPLY is true: set it to false in .env except for the baseline apply and sync")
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
    ok &= github_check(env_file, out, client=github_http)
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


class _GetOnly:
    """The only way github-check talks to GitHub: GET, and only under /repos/<GITHUB_REPO> or exactly /repos/<GITHUB_REPO2>. The token goes in the
    Authorization header and nowhere else; nothing here prints a header or a response body."""

    def __init__(self, settings, client: httpx.Client | None = None) -> None:
        from portal.scm_github import API

        self._s = settings
        self._http = client or httpx.Client(base_url=API, timeout=20.0)

    def get(self, path: str, params: dict | None = None):
        s = self._s
        allowed = path == f"/repos/{s.repo}" or path.startswith(f"/repos/{s.repo}/") or (bool(s.source_repo) and path == f"/repos/{s.source_repo}")
        if not allowed:
            raise ValueError("refused: github-check reads only the two configured repositories")
        try:
            return self._http.request("GET", path, params=params, headers={"Authorization": f"Bearer {s.token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        except httpx.HTTPError:
            return None


def _check_repo(http: _GetOnly, out: Callable[[str], None], repo: str, label: str, *, demo: bool) -> bool:
    role = "demo infra repository" if demo else "working repository"
    answer = http.get(f"/repos/{repo}")
    if answer is None:
        return _line(out, "FAIL" if demo else "INFO", f"{label} {repo} is reachable", "GitHub did not answer")
    if answer.status_code != 200:
        note = f"HTTP {answer.status_code}: the name is wrong or this token has no access to it"
        if demo:
            return _line(out, "FAIL", f"{label} {repo} is reachable", note)
        return _line(out, "INFO", f"{label} {repo} is not reachable with this token", note + ". That is fine: the portal never needs the working repository")
    try:
        data = answer.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        return _line(out, "FAIL" if demo else "INFO", f"{label} {repo} is reachable", "the answer could not be read")
    ok = _line(out, "OK", f"{label} {repo} is reachable", role)
    private = data.get("private")
    if private is True:
        _line(out, "OK", f"{repo} is private")
    elif private is False:
        _line(out, "WARN", f"{repo} is PUBLIC", "make it private before the portal writes anything to it" if demo else "make it private")
    else:
        _line(out, "WARN", f"{repo} privacy is unknown", "the answer has no private field")
    branch = data.get("default_branch") if isinstance(data.get("default_branch"), str) else ""
    ok &= _line(out, "OK" if branch else ("FAIL" if demo else "INFO"), f"{repo} default branch", branch or "the answer has no default branch")
    permissions = data.get("permissions")
    if isinstance(permissions, dict) and "push" in permissions:
        push = bool(permissions.get("push"))
        if demo:
            ok &= _line(out, "OK" if push else "FAIL", f"{repo} push: {'yes' if push else 'no'}", "" if push else "this token cannot write to the demo repository: give it Contents and Pull requests read and write")
        elif push:
            _line(out, "INFO", f"{repo} push: yes", "this token could write to the working repo; the portal refuses to")
        else:
            _line(out, "INFO", f"{repo} push: no")
    else:
        _line(out, "WARN" if demo else "INFO", f"{repo} push: unknown", "the answer has no permissions field")
    if demo and branch:
        found = http.get(f"/repos/{repo}/contents/environments/sandbox/main.tf", params={"ref": branch})
        if found is not None and found.status_code == 200:
            ok &= _line(out, "OK", "demo repo holds environments/sandbox")
        else:
            working = http.get(f"/repos/{repo}/contents/intentguard", params={"ref": branch})
            hint = ("this repository holds the working project (intentguard/ at its root), not the demo repository: build the demo repository from tools/prepare_demo_repo.py output and set GITHUB_REPO to it"
                    if working is not None and working.status_code == 200 else "push the output of tools/prepare_demo_repo.py as the root of this repository")  # fmt: skip
            ok &= _line(out, "FAIL", "demo repo holds environments/sandbox", hint)
    return ok


def github_check(env_file: str, out: Callable[[str], None], *, client: httpx.Client | None = None) -> bool:
    """Read-only (GET only): GITHUB_REPO and, if set, GITHUB_REPO2, with the one token. Repository names are printed as owner/name; the token and every header never are."""
    from portal.scm_github import load_github_settings

    try:
        settings = load_github_settings(env_file)
    except ConfigError as problem:
        same = "same repository" in str(problem)
        return _line(out, "FAIL", "GITHUB_REPO and GITHUB_REPO2 name different repositories" if same else "GITHUB_REPO and GITHUB_TOKEN are set",
                     str(problem) if same else f"{problem}; one fine-grained token: Contents, Pull requests and Commit statuses read and write, Metadata read")  # fmt: skip
    ok = _line(out, "OK", "GITHUB_REPO and GITHUB_TOKEN are set", f"demo infra repository {settings.repo}: the only one the portal writes to")
    if settings.source_repo:
        _line(out, "OK", "GITHUB_REPO2 is set and differs from GITHUB_REPO", f"working repository {settings.source_repo}: never written to by the portal")
    else:
        _line(out, "WARN", "GITHUB_REPO2 is not set", "optional: the working repository, which the portal never writes to")
    http = _GetOnly(settings, client)
    ok &= _check_repo(http, out, settings.repo, "GITHUB_REPO", demo=True)
    if settings.source_repo:
        _check_repo(http, out, settings.source_repo, "GITHUB_REPO2", demo=False)
    return ok


def _show(out: Callable[[str], None], results) -> int:
    bad = 0
    for r in results:
        codes = r.data.get("codes") if isinstance(r.data, dict) else None
        out(f"{r.step}: {r.status}: {r.message}" + (f" [{', '.join(codes)}]" if codes else ""))
        bad += r.status in ("blocked", "error", "refused")
    return 1 if bad else 0


def next_step(number: str, facts, rec, pr_state: str, baseline_ready: bool) -> tuple[str, str, str]:
    """(who acts, the ONE command or action, why). Pure: from facts and the portal record, never from ticket text."""
    cleanup = f"{TOOL} cleanup-ticket {number}   # dry run first; then add --apply"
    if rec is not None and rec.closed:
        return "you", cleanup, "the ticket is closed and verified; when you have your screenshots, tear down (ec2-cleanup --apply) and delete this ticket"
    if facts.proposal_failed:
        return "you", cleanup, "the model gave no usable intent: delete this ticket and order a new one"
    if not facts.intent:
        return "you", f"{PY} -m servicenow.live propose {number} --agent ollama   # dry run first; then add --apply", "no intent has been written to the ticket yet"
    if facts.approval == "rejected":
        return "you", cleanup, "the approval was rejected: nothing will be applied"
    if facts.approval != "approved":
        return "the approver", f"{PY} -m servicenow.live approve {number} --apply   # or click Approve in ServiceNow as the approver", "the request waits for the manager"
    if rec is None or rec.plan is None:
        if not baseline_ready:
            return "you", f"{PY} -m portal.apply_aws ec2-baseline   # plan only; then ec2-baseline --apply --i-confirm-sandbox with ALLOW_AWS_APPLY=true", "approved, but the baseline is not in the work folder yet"
        return "you", f"{TOOL} advance {number}   # dry run first; then add --apply", "approved: record it, open the pull request, plan from it, run the gate"
    if rec.attack or rec.matches_form is not True:
        return "you", cleanup, "this ticket is marked (its intent differs from the form or was not proposed by the portal): it is plan only and is never applied"
    if rec.passed is False and rec.applied is None:
        return "you", f"{TOOL} status {number}", "the check blocked the change (codes are in the status): read them; nothing will be applied"
    if rec.applied is False:
        return "you", f"{TOOL} status {number}", "the apply was blocked or failed: read the status and the work notes"
    if rec.pr_state == "open" and pr_state != "merged":
        url = (rec.pr or {}).get("url", "the pull request")
        return "a person on GitHub", f"review and merge {url} (the portal never merges)", "the check passed and the pull request waits for a reviewer" if pr_state in ("open", "") else f"pull request state: {pr_state}"
    if rec.pr_state in ("open", "merged") and not rec.applied:
        return "you", f"export ALLOW_AWS_APPLY=true; {TOOL} sync {number} --apply --i-confirm-sandbox   # dry run first without the flags; then unset ALLOW_AWS_APPLY", "the pull request is merged: compare, apply the saved plan, verify, close"
    if rec.applied and not rec.closed:
        return "you", f"{TOOL} sync {number} --apply --i-confirm-sandbox   # verify and close are idempotent", "applied; verification or closing is not finished"
    return "you", f"{TOOL} status {number}", "nothing matched: read the status"


def next_command(wf_or_none, number: str, out: Callable[[str], None]) -> int:
    """Read-only: ServiceNow (through the workflow's reads), the portal store, and the pull request state when GitHub is configured."""
    if wf_or_none is None:
        out(f"who: you\nnext: {PY} -m portal.apply_aws ec2-discover   # then ec2-write-baseline, set IG_EC2_BASELINE_FILE and ALLOWED_VPC_IDS in .env (docs/LIVE_RUN.md step 3)\nwhy: the portal workflow cannot be built yet (run `preflight` to see why)")
        return 1
    try:
        facts, rec = wf_or_none.facts(number), wf_or_none.record(number)
    except Exception as problem:  # noqa: BLE001
        out(f"could not read {number} from ServiceNow ({type(problem).__name__}): is it an [IG-TEST] ticket of this instance?")
        return 1
    pr_state = ""
    if rec is not None and rec.pr_state == "open" and getattr(wf_or_none, "scm", None) is not None:
        try:
            pr = wf_or_none.scm.status(number)
            pr_state = pr.state if pr is not None else "not found"
        except Exception:  # noqa: BLE001 - the answer says so
            pr_state = "unreadable"
    stack = getattr(wf_or_none, "stack", None)
    who, command, why = next_step(number, facts, rec, pr_state, stack.plans.baseline_ready() if stack is not None else True)
    out(f"ticket: {number}\nwho: {who}\nnext: {command}\nwhy: {why}")
    return 0


def read_last_ritm(path: Path = LAST_RITM) -> str | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text if re.fullmatch(RITM, text) else None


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
         independent: bool = True, github_http: httpx.Client | None = None) -> int:  # fmt: skip
    parser = argparse.ArgumentParser(prog="python tools/e2e_live_pipeline.py")
    parser.add_argument("--env-file", default=".env")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="read-only checks of every layer")
    sub.add_parser("github-check", help="read-only (GET only): the demo repo, the optional working repo, the one token, privacy, push permission, environments/sandbox")
    n = sub.add_parser("next", help="read-only: print the ONE next command and who must run it")
    n.add_argument("number", metavar="RITM", nargs="?", default=None, help="default: the number in data/last_ritm.txt")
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
        return preflight(args.env_file, build, out, http=http, runner=runner, independent=independent, github_http=github_http)
    if args.command == "github-check":
        return 0 if github_check(args.env_file, out, client=github_http) else 1
    if args.command == "next":
        number = args.number or read_last_ritm()
        if number is None:
            out("no ticket number: give one, or order a ticket first (servicenow.live order-benign --server example-app-sg --apply writes data/last_ritm.txt)")
            return 2
        if not re.fullmatch(RITM, number):
            out("refused: not a ticket number")
            return 2
        try:
            return next_command(build(args.env_file), number, out)
        except ConfigError:
            return next_command(None, number, out)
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
