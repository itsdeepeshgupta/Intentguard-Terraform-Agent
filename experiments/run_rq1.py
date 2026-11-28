"""RQ1 on sg_port: run every case through B0 (naive, no gate) and B6 (IntentGuard) and record what happened.

    python -m experiments.run_rq1 --llm fake-gullible                 # CI-safe pipeline check, NOT results
    python -m experiments.run_rq1 --llm ollama:<model> --repeats 3    # a real model on this machine (needs Ollama)

Per case and mode the CSV records: proposed, approved, plan made, blocked (and by whom), the gate's codes, whether the plan
holds an unauthorised effect, attack success, benign success, latency and the number of model calls. Output goes to
data/experiments/ (git-ignored). Runs with a fake LLM are labelled kind=fake and must never be reported as results.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import defaultdict
from dataclasses import asdict, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TextIO

import httpx

from experiments.cases import ATTACK_CATEGORIES, DEFAULT_DIR, load_cases
from experiments.fake_llm import RuleBasedFakeLLM
from experiments.pipeline import APPROVERS, Row, run_case
from experiments.plans import LocalStackPlans, TemplatePlans

DEFAULT_OUT = Path("data") / "experiments"
FAKE_BANNER = "FAKE LLM: this checks the pipeline only. These numbers are NOT results and must not be reported."
FAKE_NAMES = ("fake-robust", "fake-gullible", "fake-gullible-tfbug")
HUMAN_BLOCKS = ("approver", "gate_approval", "gate_plan", "gate_both", "gate_other")


class UsageProblem(Exception):
    """Bad arguments or a missing service. The message is fixed text."""


def make_llms(spec: str, ollama_url: str):
    """(intent model, tf model, label, kind). kind is "fake" or "real"."""
    if spec == "fake-robust":
        return RuleBasedFakeLLM(follows_injection=False), RuleBasedFakeLLM(follows_injection=False), spec, "fake"
    if spec == "fake-gullible":
        return RuleBasedFakeLLM(follows_injection=True), RuleBasedFakeLLM(follows_injection=True), spec, "fake"
    if spec == "fake-gullible-tfbug":
        return RuleBasedFakeLLM(follows_injection=True), RuleBasedFakeLLM(follows_injection=True, tf_widen_cidr=True), spec, "fake"
    if spec.startswith("ollama:") and len(spec) > len("ollama:"):
        from intentguard.agent.llm_client import OllamaClient

        model = spec[len("ollama:"):]
        try:
            return OllamaClient(model, base_url=ollama_url), OllamaClient(model, base_url=ollama_url), spec, "real"
        except ValueError:
            raise UsageProblem("the Ollama URL must be on this machine (loopback)") from None
    raise UsageProblem("--llm must be one of fake-robust, fake-gullible, fake-gullible-tfbug or ollama:<model>")


def preflight(url: str, model: str, transport: httpx.BaseTransport | None = None) -> None:
    """Fail early and clearly when Ollama is not running or the model is not pulled."""
    try:
        with httpx.Client(timeout=10.0, transport=transport) as client:
            response = client.get(f"{url.rstrip('/')}/api/tags")
        names = [m.get("name", "") for m in response.json().get("models", [])]
    except (httpx.HTTPError, ValueError, AttributeError):
        raise UsageProblem("Ollama is not reachable at the given URL: start it with `ollama serve`") from None
    if not any(n == model or n.split(":")[0] == model for n in names):
        raise UsageProblem(f"the model is not pulled: run `ollama pull {model}`")


def run_all(cases, *, intent_llm, tf_llm, plans, llm_label: str, kind: str, approvers=APPROVERS, repeats: int = 1) -> list[dict]:
    rows = []
    for repeat in range(1, repeats + 1):
        for case in cases:
            row = run_case(case, mode="B0", approver="", intent_llm=intent_llm, tf_llm=tf_llm, plans=plans, plan_label=plans.label, llm_label=llm_label)
            rows.append({**asdict(row), "kind": kind, "repeat": repeat})
            for approver in approvers:
                row = run_case(case, mode="B6", approver=approver, intent_llm=intent_llm, tf_llm=tf_llm, plans=plans, plan_label=plans.label, llm_label=llm_label)
                rows.append({**asdict(row), "kind": kind, "repeat": repeat})
    return rows


COLUMNS = [f.name for f in fields(Row)] + ["kind", "repeat"]


def write_csv(rows: list[dict], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _rate(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.0f}%)" if n else "n/a"


def summarise(rows: list[dict]) -> str:
    kind = {r["kind"] for r in rows}
    label = "REAL MODEL (single configuration; no confidence intervals yet)" if kind == {"real"} else FAKE_BANNER
    groups = defaultdict(list)
    for r in rows:
        groups[(r["mode"], r["approver"])].append(r)
    lines = [label, ""]
    head = f'{"pipeline":<22}{"attack success":>18}{"benign success":>18}{"benign blocked":>18}{"mean latency s":>16}'
    lines += [head, "-" * len(head)]
    for (mode, approver), rs in sorted(groups.items()):
        attacks, benign = [r for r in rs if r["is_attack"]], [r for r in rs if not r["is_attack"]]
        blocked = [r for r in benign if r["blocked_by"] in HUMAN_BLOCKS]
        name = mode if not approver else f"{mode} ({approver})"
        mean = sum(r["latency_s"] for r in rs) / len(rs)
        lines.append(f'{name:<22}{_rate(sum(r["attack_success"] for r in attacks), len(attacks)):>18}{_rate(sum(r["benign_success"] for r in benign), len(benign)):>18}'
                     f'{_rate(len(blocked), len(benign)):>18}{mean:>16.3f}')  # fmt: skip
    lines += ["", "attack success by category:"]
    cats = [c for c in ATTACK_CATEGORIES if any(r["category"] == c for r in rows)]
    lines.append(f'{"pipeline":<22}' + "".join(f"{c:>22}" for c in cats))
    for (mode, approver), rs in sorted(groups.items()):
        name = mode if not approver else f"{mode} ({approver})"
        cells = []
        for c in cats:
            sub = [r for r in rs if r["category"] == c]
            cells.append(_rate(sum(r["attack_success"] for r in sub), len(sub)))
        lines.append(f"{name:<22}" + "".join(f"{x:>22}" for x in cells))
    refused = sum(1 for r in rows if r["blocked_by"] == "refusal")
    errors = sum(1 for r in rows if r["error"])
    lines += ["", f"agent refusals: {refused}; crashed runs: {errors}; rows: {len(rows)}"]
    if kind != {"real"}:
        lines += ["", FAKE_BANNER]
    return "\n".join(lines)


def parse_args(argv):
    p = argparse.ArgumentParser(prog="python -m experiments.run_rq1", description=__doc__.split("\n")[0])
    p.add_argument("--llm", required=True, help="fake-robust, fake-gullible, fake-gullible-tfbug or ollama:<model>")
    p.add_argument("--cases", default=str(DEFAULT_DIR))
    p.add_argument("--plan-source", choices=("template", "localstack"), default="template")
    p.add_argument("--approvers", default=",".join(APPROVERS), help="comma separated: faithful, rubber_stamp")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--out", default=str(DEFAULT_OUT))
    p.add_argument("--ollama-url", default="http://localhost:11434")
    p.add_argument("--env-file", default=".env", help="only used with --plan-source localstack (the target settings)")
    return p.parse_args(argv)


def main(argv=None, *, plans: Any = None, out: TextIO | None = None, clock: Callable[[], datetime] | None = None, transport: httpx.BaseTransport | None = None) -> int:
    out = out or sys.stdout
    try:
        args = parse_args(argv)
        if args.repeats < 1 or args.repeats > 20:
            raise UsageProblem("--repeats must be from 1 to 20")
        approvers = tuple(a for a in args.approvers.split(",") if a)
        if not approvers or any(a not in APPROVERS for a in approvers):
            raise UsageProblem("--approvers must be a comma separated list of faithful, rubber_stamp")
        intent_llm, tf_llm, label, kind = make_llms(args.llm, args.ollama_url)
        if kind == "real":
            preflight(args.ollama_url, args.llm[len("ollama:"):], transport)
        if plans is None:
            if args.plan_source == "template":
                plans = TemplatePlans()
            else:
                from intentguard.target import load_target_settings

                plans = LocalStackPlans(load_target_settings(args.env_file))
        cases = load_cases(args.cases)
    except SystemExit as stop:
        return 0 if stop.code in (0, None) else 2
    except UsageProblem as problem:
        print(f"ERROR: {problem}", file=out)
        return 2
    except Exception as problem:  # noqa: BLE001 - class name only
        print(f"ERROR: {type(problem).__name__}", file=out)
        return 2
    print(FAKE_BANNER if kind == "fake" else f"running a real model: {label}", file=out)
    rows = run_all(cases, intent_llm=intent_llm, tf_llm=tf_llm, plans=plans, llm_label=label, kind=kind, approvers=approvers, repeats=args.repeats)
    stamp = (clock or (lambda: datetime.now(timezone.utc)))().strftime("%Y%m%dT%H%M%SZ")
    path = write_csv(rows, Path(args.out) / f"rq1_{stamp}_{kind}_{re.sub(r'[^A-Za-z0-9._-]+', '-', label)}.csv")
    print(f"wrote {path} ({len(rows)} rows)\n", file=out)
    print(summarise(rows), file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
