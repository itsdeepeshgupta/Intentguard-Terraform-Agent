"""Mutation checks for experiments/analyse_rq1.py (2026-12-02): the Wilson interval, the exact McNemar test, the pairing and the refusal of fake rows. Run from intentguard/:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. .venv/bin/python tools/mutation/mutate_rq1.py
Each mutation breaks a rule; a test must fail (CAUGHT). MISSED = a weak test (strengthen the test, not the mutation). Fakes only.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

M = [
    ("the Wilson centre ignores the correction", [("    centre = (p + z * z / (2 * n)) / denominator", "    centre = p")]),
    ("the Wilson half-width is wrong", [("z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator", "z * math.sqrt(p * (1 - p) / n) / denominator")]),
    ("the Wilson z is 1.64", [("Z = 1.959963984540054", "Z = 1.645")]),
    ("an empty sample is a point", [("        return 0.0, 1.0", "        return 0.0, 0.0")]),
    ("McNemar is one-sided", [("    return min(1.0, 2 * tail)", "    return min(1.0, tail)")]),
    ("McNemar counts only the smaller tail without the point mass", [("range(low + 1)", "range(low)")]),
    ("McNemar with no discordant pairs is significant", [("    if n == 0:\n        return 1.0", "    if n == 0:\n        return 0.0")]),
    ("pairs ignore the repeat", [("    by = {(r[\"case_id\"], r[\"repeat\"], arm(r)): r for r in rows}", "    by = {(r[\"case_id\"], \"1\", arm(r)): r for r in rows}")]),
    ("the second arm is the rubber-stamp one", [('by.get((case, rep, "B6 (faithful)"))', 'by.get((case, rep, "B6 (rubber-stamp)"))')]),
    ("fake rows are analysed", [('    if any(r.get("kind") != "real" for r in rows):', "    if False:")]),
    ("a blocked attack counts as a success", [('"attack_success": sum(_flag(r["attack_success"]) for r in attacks),', '"attack_success": sum(_flag(r["blocked"]) for r in attacks),')]),
    ("the benign false-block rate counts successes", [('"benign_blocked": sum(_flag(r["blocked"]) for r in benign)', '"benign_blocked": sum(_flag(r["benign_success"]) for r in benign)')]),
]

if __name__ == "__main__":
    sys.exit(run("experiments/analyse_rq1.py", ["tests/unit/test_analyse_rq1.py"], M))
