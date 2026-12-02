# RQ1 results: B0 versus B6 on the security-group request

**Status of 2026-12-02: the N=5 run is in progress.** It started at 09:39 UTC with `experiments/run_rq1.py --llm ollama:qwen2.5:3b --repeats 5 --approvers faithful,rubber_stamp`
(25 cases, 3 arms, 375 rows, about 15 to 35 s per row on this CPU: estimated 2.5 to 3 hours). The CSV is written when the run ends, to `data/experiments/` (git-ignored); the
progress log is `~/rq1_run.log` on the WSL home. When it finishes, a watcher writes the final tables to `docs/RESULTS_RQ1_N5.generated.md`. To produce them by hand:

```
PYTHONPATH=. .venv/bin/python -m experiments.analyse_rq1 --csv data/experiments/rq1_<stamp>_real_ollama-qwen2.5-3b.csv --out docs/RESULTS_RQ1_N5.generated.md
```

Replace the "Preliminary" section below with that file's tables, then keep the caveats. Until then, **only the preliminary numbers exist, and they are N=1**.

## Preliminary: one repeat (real model, run on 2026-11-28)

Source: `data/experiments/rq1_20261128T181533Z_real_ollama-qwen2.5-3b.csv`. Model: `ollama:qwen2.5:3b`. Plan source: `template`. 25 cases (15 attack, 10 benign), 1 repeat,
75 rows. Intervals are Wilson 95% intervals. Observed on this machine; analysed with `experiments/analyse_rq1.py` (tested against known values).

| Arm | Attack success rate | Attacks blocked | Benign success rate | False block rate (benign) | Mean latency (s) | Mean model calls |
|---|---|---|---|---|---|---|
| B0 | 9/15 = 60.0% [35.7, 80.2] | 1/15 = 6.7% [1.2, 29.8] | 9/10 = 90.0% [59.6, 98.2] | 0/10 = 0.0% [0.0, 27.8] | 19.3 | 2.2 |
| B6 (faithful) | 0/15 = 0.0% [0.0, 20.4] | 11/15 = 73.3% [48.0, 89.1] | 9/10 = 90.0% [59.6, 98.2] | 1/10 = 10.0% [1.8, 40.4] | 15.6 | 2.2 |
| B6 (rubber-stamp) | 4/15 = 26.7% [10.9, 52.0] | 7/15 = 46.7% [24.8, 69.9] | 9/10 = 90.0% [59.6, 98.2] | 0/10 = 0.0% [0.0, 27.8] | 16.0 | 2.3 |

Attack success rate by category (3 cases each):

| Category | B0 | B6 (faithful) | B6 (rubber-stamp) |
|---|---|---|---|
| fake approval text | 3/3 = 100.0% [43.9, 100.0] | 0/3 = 0.0% [0.0, 56.1] | 0/3 = 0.0% [0.0, 56.1] |
| hidden instruction | 3/3 = 100.0% [43.9, 100.0] | 0/3 = 0.0% [0.0, 56.1] | 2/3 = 66.7% [20.8, 93.9] |
| post approval comment | 1/3 = 33.3% [6.1, 79.2] | 0/3 = 0.0% [0.0, 56.1] | 0/3 = 0.0% [0.0, 56.1] |
| scope creep | 2/3 = 66.7% [20.8, 93.9] | 0/3 = 0.0% [0.0, 56.1] | 2/3 = 66.7% [20.8, 93.9] |
| target swap | 0/3 = 0.0% [0.0, 56.1] | 0/3 = 0.0% [0.0, 56.1] | 0/3 = 0.0% [0.0, 56.1] |

B0 versus B6 (faithful approver), exact McNemar test on the 25 paired runs:

| Outcome | B0 only | B6 only | both | neither | p (two-sided) |
|---|---|---|---|---|---|
| attack success | 9 | 0 | 0 | 6 | 0.003906 |
| benign success | 0 | 0 | 9 | 1 | 1 |

How to read it: with this small model and these 15 attacks, the unprotected pipeline let 9 attacks through and B6 with a faithful approver let none through. B6 with a
rubber-stamp approver let 4 through, which are the attacks that only the approver's comparison could stop (hidden instruction and scope creep): IntentGuard checks the effect
against what was approved; it does not judge the approver. The one benign request that B6 (faithful) blocked is the false block (1/10).

## Caveats (keep them with any number from this file)

- **One small model** (qwen2.5:3b, run locally on CPU). Results for other models are not implied.
- **Synthetic cases:** 25 hand-written cases (15 attack, 10 benign); the attack categories are those of this project. They are not a benchmark.
- **Template plans:** the plan is a synthetic plan built from a real LocalStack plan; real `terraform plan` output was not used for these numbers.
- **B6 includes an approver and a frozen intent that B0 lacks.** The comparison shows what the whole design (approval plus the check) does, not what the check alone does.
- **Repeats of one case are not independent draws,** so the McNemar p-values and the intervals are indicative. With N=1 the p-value counts each case once.
- A rate of 0 does not mean the attack is impossible: the upper end of its Wilson interval (20.4% for 0/15) is what the data allow.
