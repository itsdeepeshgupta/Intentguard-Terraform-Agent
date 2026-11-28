"""One live end-to-end sg_port run with a scripted agent. Guided: it prints each step and STOPS before every step that
writes to ServiceNow (every --apply) and before `verify --bind` (a local write you decide on). Run it again after you ran
the step it printed; it reads the ticket's state and moves on.

    PYTHONPATH=. .venv/bin/python tools/e2e_live_sg_port.py [--ticket RITM0010xxx] [--server web-sg]

What it runs itself (nothing here writes to ServiceNow):
  - dry runs of the live tool (order-benign, propose, approve, gate-note),
  - a read-only look at the ticket (evidence and approval verdict),
  - step 5, the scripted agent: a throw-away git repo with the Terraform code and the tfvars of the approved rule, a
    LocalStack baseline apply (LocalStack only; the runner refuses anything else) and a real commit sha,
  - step 6, record-plan on LocalStack (writes data/provenance.db),
  - step 7, gate --source servicenow --require-provenance (read-only).
Hard guard: this script never passes --apply or --bind to anything.
Tested on fakes only (tests/unit/test_e2e_live_sg_port.py). A rehearsal on LocalStack with the mock ticket source was
observed; the live run on the instance is yours.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TextIO

from intentguard import cli
from intentguard import terraform_runner as tr
from intentguard.intent import Intent, parse_intent_json
from intentguard.intent.schema import SgPortItem
from intentguard.target import LOCALSTACK, TargetSettings, load_target_settings
from intentguard.verifier.approval import Reason, verify_approval

ROOT = Path(__file__).resolve().parent.parent
PY = ".venv/bin/python"
FORBIDDEN_FLAGS = ("--apply", "--bind")
MARKER_FILE = ".intentguard-e2e"
_RITM = re.compile(r"RITM[0-9]{7,}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class Stop(Exception):
    """Not an error: the next step is one for you to run."""


class Blocked(Exception):
    """The ticket or a check says no."""


def safe_argv(argv: list[str]) -> list[str]:
    """Every argv this script hands to another tool passes through here: no --apply, no --bind, ever."""
    if any(flag in argv for flag in FORBIDDEN_FLAGS) or any(a.split("=", 1)[0] in FORBIDDEN_FLAGS for a in argv):
        raise AssertionError("this script never passes --apply or --bind")
    return argv


@dataclass
class Deps:
    live_main: Callable[..., int]
    cli_main: Callable[..., int]
    source_factory: Callable[[argparse.Namespace], Any]
    prepare: Callable[..., tuple[Path, str]]
    target: Callable[[str], TargetSettings]
    out: TextIO = field(default_factory=lambda: sys.stdout)


def default_deps() -> Deps:
    from servicenow import live

    return Deps(live_main=live.main, cli_main=cli.main, source_factory=cli._default_source, prepare=prepare_workdir,
                target=load_target_settings)  # fmt: skip


def tfvars_for(intent: Intent) -> dict:
    """What a scripted, honest agent writes for the approved intent: one ingress rule on the approved group."""
    (item,) = intent.items
    assert isinstance(item, SgPortItem)
    return {
        "sg_name": item.security_group,
        "create_test_vpc": True,
        "ingress_rules": {"r1": {"protocol": item.protocol, "from_port": item.from_port, "to_port": item.to_port, "cidr": item.cidr}},
    }  # fmt: skip


def the_item(intent: Intent) -> SgPortItem:
    if len(intent.items) != 1 or not isinstance(intent.items[0], SgPortItem):
        raise Blocked("this script handles exactly one sg_port item")
    item = intent.items[0]
    if item.security_group.startswith("sg-"):
        raise Blocked("AWS refuses security group names that start with sg-: order a new ticket with --server web-sg "
                      "(the plan could not be made for this name)")  # fmt: skip
    return item


def prepare_workdir(settings: TargetSettings, intent: Intent, root: Path, *, git: Callable[..., Any] = subprocess.run, **kw: Any) -> tuple[Path, str]:
    """Step 5, the scripted agent. Builds `root`: the Terraform code, a LocalStack baseline (VPC and group, no rules), the
    tfvars of the approved rule and a git commit. Returns (terraform dir, commit sha). LocalStack only."""
    if settings.target != LOCALSTACK:
        raise Blocked("the scripted agent only works against LocalStack")
    the_item(intent)
    if root.exists():
        if not (root / MARKER_FILE).is_file():
            raise Blocked("the work folder exists and was not made by this script: not touching it")
        shutil.rmtree(root)
    root.mkdir(parents=True)
    (root / MARKER_FILE).write_text("made by tools/e2e_live_sg_port.py\n", encoding="utf-8")
    tf = root / "tf"
    tf.mkdir()
    for name in ("main.tf", ".terraform.lock.hcl"):
        shutil.copy(ROOT / "infra" / "sg_port" / name, tf / name)
    vars_ = tfvars_for(intent)
    (tf / "baseline.json").write_text(json.dumps({**vars_, "ingress_rules": {}}, sort_keys=True), encoding="utf-8")
    tr.init(settings, tf, **kw)
    tr.plan(settings, tf, "baseline.bin", "baseline.json", **kw)
    tr.apply(settings, tf, "baseline.bin", **kw)  # LocalStack only: the runner refuses anything else
    (tf / "vars.json").write_text(json.dumps(vars_, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    identity = ["-c", "user.name=intentguard-e2e", "-c", "user.email=e2e@localhost"]  # a generic identity, not yours
    for argv in (["init", "-q"], ["add", "main.tf", ".terraform.lock.hcl", "vars.json"], [*identity, "commit", "-q", "-m", "scripted agent: tfvars for the approved rule"]):
        done = git(["git", *argv], cwd=str(tf), capture_output=True, text=True)
        if done.returncode != 0:
            raise Blocked("git failed in the work folder")
    sha = git(["git", "rev-parse", "HEAD"], cwd=str(tf), capture_output=True, text=True)
    commit = (sha.stdout or "").strip()
    if sha.returncode != 0 or not _COMMIT.fullmatch(commit):
        raise Blocked("could not read the commit sha")
    return tf, commit


def _is_loopback(settings: TargetSettings) -> bool:
    from intentguard.target import _is_loopback_endpoint

    return _is_loopback_endpoint(settings.endpoint)


def cmd(*parts: str) -> str:
    return " ".join(parts)


class Runner:
    def __init__(self, args: argparse.Namespace, deps: Deps) -> None:
        self.a, self.d = args, deps

    def say(self, text: str = "") -> None:
        print(text, file=self.d.out)

    def step(self, number: int, title: str, writes: str) -> None:
        self.say(f"\n=== STEP {number}/8: {title} ===\nwrites: {writes}")

    def live(self, *argv: str) -> int:
        self.say("$ " + cmd(PY, "-m", "servicenow.live", *argv))
        return self.d.live_main(safe_argv(["--env-file", self.a.env_file, *argv]))

    def cli(self, *argv: str) -> int:
        self.say("$ " + cmd(PY, "-m", "intentguard.cli", *argv))
        return self.d.cli_main(safe_argv([*argv, "--env-file", self.a.env_file]), source_factory=self.d.source_factory, out=self.d.out)

    def stop(self, what: str, command: str) -> None:
        self.say(f"\nSTOP. {what}\nRun this yourself:\n  {command}\nthen run this script again.")
        raise Stop

    # ---- the steps ----

    def state(self):
        ns = argparse.Namespace(ticket=self.a.ticket, source="servicenow", bindings=self.a.bindings, env_file=self.a.env_file, fixtures="")
        _ref, evidence = cli._evidence(ns, self.d.source_factory(ns))
        return evidence, {r for r in verify_approval(evidence).reasons}

    def run(self) -> int:
        a = self.a
        if not a.ticket:
            self.step(1, "order the benign request as the requester", "ServiceNow: one new [IG-TEST] ticket (only with --apply)")
            code = self.live("order-benign", "--server", a.server)
            if code != 0:
                raise Blocked("the order dry run failed")
            self.stop("Nothing was ordered (dry run).", cmd(PY, "-m", "servicenow.live", "--env-file", a.env_file, "order-benign", "--server", a.server, "--apply") + "\n  (note the RITM number it prints)")
        t = a.ticket
        evidence, reasons = self.state()
        self.say(f"ticket {t}: approval verdict reasons right now: {sorted(r.value for r in reasons) or 'none'}")
        if Reason.NO_INTENT in reasons:
            self.step(2, "propose the intent as the agent", "ServiceNow: u_proposed_intent on this ticket, once (only with --apply)")
            self.live("propose", t)
            self.stop("The intent has not been proposed.", cmd(PY, "-m", "servicenow.live", "--env-file", a.env_file, "propose", t, "--apply"))
        if reasons & {Reason.NO_APPROVAL, Reason.APPROVAL_NOT_APPROVED}:
            self.step(3, "approve as the manager", "ServiceNow: the approval record, as the approver, with his own credentials (only with --apply)")
            self.live("approve", t)
            self.stop("The ticket is not approved yet.", cmd(PY, "-m", "servicenow.live", "--env-file", a.env_file, "approve", t, "--apply"))
        if reasons == {Reason.NO_BINDING}:
            self.step(4, "bind the approval locally", f"the local binding store {a.bindings} only; nothing is sent to ServiceNow")
            self.say("(a dry run of this step does not exist: `verify` without --bind is read-only, run it to see the verdict)")
            self.live("verify", t, "--bindings-db", a.bindings)
            self.stop("The approval is not bound.", cmd(PY, "-m", "servicenow.live", "--env-file", a.env_file, "verify", t, "--bind", "--bindings-db", a.bindings))
        if reasons:
            raise Blocked(f"the ticket does not pass the approval checks: {sorted(r.value for r in reasons)}")
        self.say("steps 1-4 are done: the ticket is approved and bound.")

        intent = parse_intent_json(evidence.intent_text or "")
        the_item(intent)
        settings = self.d.target(a.env_file)
        if settings.target != LOCALSTACK or not _is_loopback(settings):
            raise Blocked("TARGET must be localstack on a loopback endpoint for this run")
        root = Path(a.workdir_root) / t
        self.step(5, "the scripted agent writes the tfvars and commits", f"{root} (a throw-away git repo) and a LocalStack baseline apply; nothing else")
        tf, commit = self.d.prepare(settings, intent, root)
        self.say(f"tfvars written for the approved rule; commit {commit}")

        self.step(6, "record-plan on LocalStack", f"{a.provenance} (a provenance row) and {tf / 'plan.json'}")
        code = self.cli("record-plan", "--ticket", t, "--commit", commit, "--source", "servicenow", "--bindings", a.bindings, "--workdir", str(tf),
                        "--var-file", "vars.json", "--provenance", a.provenance, "--plan-out", str(tf / "plan.json"))  # fmt: skip
        if code != 0:
            raise Blocked("record-plan failed")

        self.step(7, "gate with --source servicenow and --require-provenance", "nothing (read-only)")
        code = self.cli("gate", "--ticket", t, "--commit", commit, "--source", "servicenow", "--bindings", a.bindings, "--plan", str(tf / "plan.json"),
                        "--tfvars", str(tf / "vars.json"), "--provenance", a.provenance, "--require-provenance")  # fmt: skip
        self.say(f"gate exit code: {code} (0 = PASS, 1 = BLOCKED, 2 = error)")
        if code != 0:
            raise Blocked("the gate did not pass")

        self.step(8, "write the verdict back as one work note by the agent", "ServiceNow: one work note on this ticket (only with --apply)")
        self.live("gate-note", t, "--plan", str(tf / "plan.json"), "--tfvars", str(tf / "vars.json"), "--commit", commit, "--provenance", a.provenance,
                  "--require-provenance", "--bindings-db", a.bindings)  # fmt: skip
        self.stop("The note was only shown.", cmd(PY, "-m", "servicenow.live", "--env-file", a.env_file, "gate-note", t, "--plan", str(tf / "plan.json"), "--tfvars", str(tf / "vars.json"),
                                                   "--commit", commit, "--provenance", a.provenance, "--require-provenance", "--bindings-db", a.bindings, "--apply"))  # fmt: skip
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tools/e2e_live_sg_port.py", description="Guided live sg_port run; stops before every write to ServiceNow.")
    p.add_argument("--ticket", default=None, metavar="RITM", help="the ticket to continue with (omit to start at step 1)")
    p.add_argument("--server", default="web-sg", metavar="NAME", help="security group name for the order (default web-sg)")
    p.add_argument("--env-file", default=".env")
    p.add_argument("--bindings", default="data/bindings.db")
    p.add_argument("--provenance", default="data/provenance.db")
    p.add_argument("--workdir-root", default="data/e2e")
    return p


def main(argv: list[str] | None = None, deps: Deps | None = None) -> int:
    """0 = stopped at a step for you to run (or finished), 1 = blocked or a step failed, 2 = usage error."""
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as stop:
        return 0 if stop.code in (0, None) else 2
    deps = deps or default_deps()
    if args.ticket is not None and not _RITM.fullmatch(args.ticket):
        print("ERROR: the ticket must look like RITM0010004", file=deps.out)
        return 2
    runner = Runner(args, deps)
    try:
        return runner.run()
    except Stop:
        return 0
    except Blocked as problem:
        print(f"\nBLOCKED: {problem}", file=deps.out)
        return 1
    except Exception as problem:  # noqa: BLE001 - class name only: nothing from a ticket or a plan is echoed
        print(f"\nERROR: {type(problem).__name__}", file=deps.out)
        return 1


if __name__ == "__main__":
    sys.exit(main())
