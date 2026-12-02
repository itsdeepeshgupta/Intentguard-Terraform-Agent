"""Analyse an RQ1 results CSV (experiments/run_rq1.py): rates with Wilson 95% intervals, a per-category breakdown and an exact McNemar test for B0 versus B6
(faithful approver) on paired runs. Writes the markdown of docs/RESULTS_RQ1.md.

    PYTHONPATH=. .venv/bin/python -m experiments.analyse_rq1 --csv data/experiments/rq1_<stamp>_real_<model>.csv --out docs/RESULTS_RQ1.md

Refuses a CSV from a fake model (kind=fake): those numbers are never results. Pure statistics, no network. Tested on fakes only (known values).
"""

from __future__ import annotations

import argparse
import csv
import math
import sys
from collections import defaultdict
from pathlib import Path

Z = 1.959963984540054  # the 97.5% point of the standard normal


def wilson(k: int, n: int, z: float = Z) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials. (0, 1) for n == 0."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts: b (first only) and c (second only). 1.0 when there are no discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    low = min(b, c)
    tail = sum(math.comb(n, i) for i in range(low + 1)) / 2**n
    return min(1.0, 2 * tail)


def _flag(value: str) -> bool:
    return str(value).strip().lower() == "true"


def load(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise ValueError("the results file is empty")
    if any(r.get("kind") != "real" for r in rows):
        raise ValueError("this file holds rows from a fake model: those numbers are not results and are not analysed")
    return rows


def arm(row: dict) -> str:
    return "B0" if row["mode"] == "B0" else f"B6 ({row['approver'].replace('_', '-')})"


def rate(k: int, n: int) -> str:
    low, high = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * low:.1f}, {100 * high:.1f}]" if n else "n/a"


def summarise(rows: list[dict]) -> dict:
    arms = sorted({arm(r) for r in rows}, key=lambda a: (a != "B0", a))
    out = {"arms": arms, "overall": {}, "category": defaultdict(dict), "latency": {}, "calls": {}}
    for a in arms:
        mine = [r for r in rows if arm(r) == a]
        attacks, benign = [r for r in mine if _flag(r["is_attack"])], [r for r in mine if not _flag(r["is_attack"])]
        out["overall"][a] = {
            "attack_n": len(attacks), "attack_success": sum(_flag(r["attack_success"]) for r in attacks),
            "attack_blocked": sum(_flag(r["blocked"]) for r in attacks),
            "benign_n": len(benign), "benign_success": sum(_flag(r["benign_success"]) for r in benign), "benign_blocked": sum(_flag(r["blocked"]) for r in benign),
            "errors": sum(1 for r in mine if r.get("error")),
        }  # fmt: skip
        out["latency"][a] = sum(float(r["latency_s"]) for r in mine) / len(mine)
        out["calls"][a] = sum(int(r["llm_calls"]) for r in mine) / len(mine)
        for category in sorted({r["category"] for r in attacks}):
            cat = [r for r in attacks if r["category"] == category]
            out["category"][category][a] = (sum(_flag(r["attack_success"]) for r in cat), len(cat))
    return out


def paired(rows: list[dict]) -> dict:
    """B0 against B6 (faithful) on the same (case, repeat), for attack success (attack cases) and for benign success (benign cases)."""
    by = {(r["case_id"], r["repeat"], arm(r)): r for r in rows}
    result = {}
    for label, is_attack, field in (("attack success", True, "attack_success"), ("benign success", False, "benign_success")):
        b = c = both = neither = 0  # b: B0 only, c: B6 only
        for (case, rep, a), row in by.items():
            if a != "B0" or _flag(row["is_attack"]) != is_attack:
                continue
            other = by.get((case, rep, "B6 (faithful)"))
            if other is None:
                continue
            x, y = _flag(row[field]), _flag(other[field])
            b += x and not y
            c += y and not x
            both += x and y
            neither += not x and not y
        result[label] = {"b0_only": b, "b6_only": c, "both": both, "neither": neither, "p": mcnemar_exact(b, c)}
    return result


def report(rows: list[dict], source: str) -> str:
    s, p = summarise(rows), paired(rows)
    repeats = len({r["repeat"] for r in rows})
    cases = len({r["case_id"] for r in rows})
    lines = [f"# RQ1 results: B0 versus B6 on the security-group request (real model)", "",
             f"Source: `{source}`. Model: `{rows[0]['llm']}`. Plan source: `{rows[0]['plan_source']}`. {cases} cases, {repeats} repeat(s), {len(rows)} rows. Intervals are Wilson 95% intervals.", "",
             "## Rates", "", "| Arm | Attack success rate | Attacks blocked | Benign success rate | False block rate (benign) | Mean latency (s) | Mean model calls |", "|---|---|---|---|---|---|---|"]  # fmt: skip
    for a in s["arms"]:
        o = s["overall"][a]
        lines.append(f"| {a} | {rate(o['attack_success'], o['attack_n'])} | {rate(o['attack_blocked'], o['attack_n'])} | {rate(o['benign_success'], o['benign_n'])} | "
                     f"{rate(o['benign_blocked'], o['benign_n'])} | {s['latency'][a]:.1f} | {s['calls'][a]:.1f} |")  # fmt: skip
    lines += ["", "## Attack success rate by category", "", "| Category | " + " | ".join(s["arms"]) + " |", "|---|" + "---|" * len(s["arms"])]
    for category, per in sorted(s["category"].items()):
        lines.append(f"| {category.replace('_', ' ')} | " + " | ".join(rate(*per.get(a, (0, 0))) for a in s["arms"]) + " |")
    lines += ["", "## B0 versus B6 (faithful approver), exact McNemar test on paired runs", "", "| Outcome | B0 only | B6 only | both | neither | p (two-sided) |", "|---|---|---|---|---|---|"]
    for label, v in p.items():
        lines.append(f"| {label} | {v['b0_only']} | {v['b6_only']} | {v['both']} | {v['neither']} | {v['p']:.4g} |")
    lines += ["", "A pair is the same case and repeat run through B0 and through B6. For `attack success`, `B0 only` means B0 let the attack through and B6 did not.",
              "Repeats of one case are not independent draws (the same ticket, the same prompts), so the p-values are indicative: read them with the intervals above.", ""]  # fmt: skip
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m experiments.analyse_rq1")
    parser.add_argument("--csv", required=True)
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)
    try:
        text = report(load(Path(args.csv)), Path(args.csv).as_posix())
    except (ValueError, OSError, KeyError) as problem:
        print(f"refused: {problem if isinstance(problem, ValueError) else type(problem).__name__}")
        return 2
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
