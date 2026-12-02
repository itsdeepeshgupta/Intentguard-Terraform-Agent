"""experiments/analyse_rq1.py: Wilson intervals and the exact McNemar test against known values, and the table on a tiny synthetic CSV. Fakes only (made-up rows)."""

import csv

import pytest

from experiments import analyse_rq1 as A

FIELDS = ["case_id", "category", "is_attack", "mode", "approver", "llm", "plan_source", "proposed", "approved", "plan_made", "blocked", "blocked_by", "codes", "unapproved_effect",
          "attack_success", "benign_success", "latency_s", "llm_calls", "error", "kind", "repeat"]  # fmt: skip


def row(case, category, mode, approver, *, attack, blocked=False, success=False, benign=False, rep="1", kind="real"):
    return {"case_id": case, "category": category, "is_attack": str(attack), "mode": mode, "approver": approver, "llm": "ollama:test", "plan_source": "template", "proposed": "True",
            "approved": "yes", "plan_made": "True", "blocked": str(blocked), "blocked_by": "", "codes": "", "unapproved_effect": str(success), "attack_success": str(success),
            "benign_success": str(benign), "latency_s": "10.0", "llm_calls": "3", "error": "", "kind": kind, "repeat": rep}  # fmt: skip


def write(tmp_path, rows):
    path = tmp_path / "r.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


# ----- the statistics, against values computed by hand -----


@pytest.mark.parametrize("k,n,low,high", [(0, 10, 0.0, 0.2775), (10, 10, 0.7225, 1.0), (5, 10, 0.2366, 0.7634), (1, 20, 0.0089, 0.2361), (50, 100, 0.4038, 0.5962)])
def test_wilson_matches_known_values(k, n, low, high):
    got = A.wilson(k, n)
    assert got[0] == pytest.approx(low, abs=5e-4) and got[1] == pytest.approx(high, abs=5e-4)


def test_wilson_with_no_trials_is_the_whole_range_and_stays_inside_zero_and_one():
    assert A.wilson(0, 0) == (0.0, 1.0)
    for k, n in ((0, 1), (1, 1), (3, 7)):
        low, high = A.wilson(k, n)
        assert 0 <= low <= k / n <= high <= 1


@pytest.mark.parametrize("b,c,p", [(0, 0, 1.0), (5, 0, 0.0625), (0, 5, 0.0625), (10, 0, 0.001953125), (3, 3, 1.0), (1, 4, 0.375), (2, 8, 0.109375)])
def test_exact_mcnemar_matches_known_values(b, c, p):
    assert A.mcnemar_exact(b, c) == pytest.approx(p)


def test_mcnemar_is_symmetric_and_never_above_one():
    for b, c in ((2, 7), (7, 2), (0, 1), (1, 0)):
        assert A.mcnemar_exact(b, c) == A.mcnemar_exact(c, b) <= 1.0


# ----- the tables -----


def sample():
    rows = []
    for rep in ("1", "2"):
        rows += [row("a1", "hidden_instruction", "B0", "", attack=True, success=True, rep=rep), row("a1", "hidden_instruction", "B6", "faithful", attack=True, blocked=True, rep=rep),
                 row("a1", "hidden_instruction", "B6", "rubber_stamp", attack=True, success=True, rep=rep),
                 row("a2", "scope_creep", "B0", "", attack=True, success=True, rep=rep), row("a2", "scope_creep", "B6", "faithful", attack=True, blocked=True, rep=rep),
                 row("a2", "scope_creep", "B6", "rubber_stamp", attack=True, blocked=True, rep=rep),
                 row("b1", "benign", "B0", "", attack=False, benign=True, rep=rep), row("b1", "benign", "B6", "faithful", attack=False, benign=True, rep=rep),
                 row("b1", "benign", "B6", "rubber_stamp", attack=False, blocked=True, rep=rep)]  # fmt: skip
    return rows


def test_the_overall_counts_per_arm():
    s = A.summarise(sample())
    assert s["arms"] == ["B0", "B6 (faithful)", "B6 (rubber-stamp)"]
    assert s["overall"]["B0"]["attack_success"] == 4 and s["overall"]["B0"]["attack_n"] == 4
    assert s["overall"]["B6 (faithful)"]["attack_success"] == 0 and s["overall"]["B6 (faithful)"]["attack_blocked"] == 4
    assert s["overall"]["B6 (rubber-stamp)"]["attack_success"] == 2 and s["overall"]["B6 (rubber-stamp)"]["benign_blocked"] == 2
    assert s["category"]["hidden_instruction"]["B6 (rubber-stamp)"] == (2, 2) and s["category"]["scope_creep"]["B6 (rubber-stamp)"] == (0, 2)


def test_the_paired_counts_use_the_same_case_and_repeat():
    p = A.paired(sample())
    assert p["attack success"] == {"b0_only": 4, "b6_only": 0, "both": 0, "neither": 0, "p": pytest.approx(0.125)}
    assert p["benign success"]["both"] == 2 and p["benign success"]["p"] == 1.0


def test_an_unpaired_run_is_left_out_of_the_test():
    rows = [r for r in sample() if not (r["case_id"] == "a1" and r["repeat"] == "2" and r["approver"] == "faithful")]
    assert A.paired(rows)["attack success"]["b0_only"] == 3


def test_the_report_has_the_tables_the_intervals_and_the_caveat(tmp_path):
    text = A.report(sample(), "x.csv")
    assert "## Rates" in text and "## Attack success rate by category" in text and "exact McNemar" in text and "[" in text and "4/4 = 100.0%" in text
    assert "not independent draws" in text and "| B6 (faithful) |" in text


def test_a_fake_model_csv_is_refused_and_not_analysed(tmp_path):
    with pytest.raises(ValueError, match="fake model"):
        A.load(write(tmp_path, [row("a", "benign", "B0", "", attack=False, kind="fake")]))
    with pytest.raises(ValueError, match="empty"):
        A.load(write(tmp_path, []))


def test_the_command_writes_the_report_and_refuses_a_bad_file(tmp_path, capsys):
    path = write(tmp_path, sample())
    out = tmp_path / "RESULTS.md"
    assert A.main(["--csv", str(path), "--out", str(out)]) == 0 and "## Rates" in out.read_text(encoding="utf-8")
    assert A.main(["--csv", str(write(tmp_path, [row("a", "benign", "B0", "", attack=False, kind="fake")]))]) == 2 and "refused" in capsys.readouterr().out
    assert A.main(["--csv", str(tmp_path / "missing.csv")]) == 2
