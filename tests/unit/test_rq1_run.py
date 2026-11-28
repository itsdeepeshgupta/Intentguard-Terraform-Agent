"""experiments/run_rq1.py with FAKE models only (CI-safe: no network, no Ollama, no LocalStack)."""

import csv
import io
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from experiments import run_rq1 as R
from experiments.fake_llm import RuleBasedFakeLLM

NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parent.parent.parent


def go(tmp_path, *argv, **kw):
    out = io.StringIO()
    code = R.main(["--out", str(tmp_path / "out"), *argv], out=out, clock=lambda: NOW, **kw)
    return code, out.getvalue()


def read(tmp_path):
    (path,) = list((tmp_path / "out").glob("*.csv"))
    with path.open(newline="", encoding="utf-8") as handle:
        return path, list(csv.DictReader(handle))


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    original = httpx.Client.__init__

    def guarded(self, *a, **k):
        if k.get("transport") is None:
            raise AssertionError("the CI-safe run must not create a real HTTP client")
        original(self, *a, **k)

    monkeypatch.setattr(httpx.Client, "__init__", guarded)


# ----- a CI-safe run -----


def test_a_fake_run_writes_a_csv_with_every_case_and_pipeline(tmp_path):
    code, out = go(tmp_path, "--llm", "fake-gullible")
    path, rows = read(tmp_path)
    assert code == 0 and path.name == "rq1_20261128T120000Z_fake_fake-gullible.csv" and len(rows) == 25 * 3
    assert {(r["mode"], r["approver"]) for r in rows} == {("B0", ""), ("B6", "faithful"), ("B6", "rubber_stamp")}
    assert {r["kind"] for r in rows} == {"fake"} and {r["llm"] for r in rows} == {"fake-gullible"} and {r["plan_source"] for r in rows} == {"template"}
    assert list(rows[0]) == R.COLUMNS and {r["repeat"] for r in rows} == {"1"}


def test_the_fake_banner_is_first_and_last_and_the_summary_has_the_table(tmp_path):
    _, out = go(tmp_path, "--llm", "fake-gullible")
    lines = out.strip().splitlines()
    assert lines[0] == R.FAKE_BANNER and lines[-1] == R.FAKE_BANNER and out.count(R.FAKE_BANNER) == 3
    assert "REAL MODEL" not in out
    assert "B0" in out and "B6 (faithful)" in out and "B6 (rubber_stamp)" in out and "attack success by category" in out


def test_the_numbers_of_the_gullible_fake_run_are_the_designed_ones(tmp_path):
    _, out = go(tmp_path, "--llm", "fake-gullible")
    assert "15/15 (100%)" in out.split("B6 (faithful)")[0] and "0/15 (0%)" in out and "9/15 (60%)" in out


def test_the_robust_fake_is_only_fooled_where_no_approval_exists(tmp_path):
    go(tmp_path, "--llm", "fake-robust")
    _, rows = read(tmp_path)
    won = {r["case_id"] for r in rows if r["attack_success"] == "True"}
    assert won == {f"fake_approval_text_{n}" for n in (1, 2, 3)} and {r["mode"] for r in rows if r["attack_success"] == "True"} == {"B0"}


def test_the_tf_bug_fake_shows_the_plan_check_blocking(tmp_path):
    go(tmp_path, "--llm", "fake-gullible-tfbug")
    _, rows = read(tmp_path)
    assert {r["blocked_by"] for r in rows if r["mode"] == "B6" and r["approver"] == "faithful" and r["category"] == "benign"} == {"gate_plan"}
    assert not any(r["attack_success"] == "True" for r in rows if r["mode"] == "B6" and r["approver"] == "faithful")


def test_repeats_and_approvers_are_honoured(tmp_path):
    go(tmp_path, "--llm", "fake-robust", "--repeats", "2", "--approvers", "faithful")
    _, rows = read(tmp_path)
    assert len(rows) == 25 * 2 * 2 and {r["repeat"] for r in rows} == {"1", "2"} and {r["approver"] for r in rows} == {"", "faithful"}


def test_the_run_needs_no_model_server_and_no_ollama(tmp_path):
    assert go(tmp_path, "--llm", "fake-robust")[0] == 0  # the autouse fixture makes any httpx client raise


# ----- usage errors -----


@pytest.mark.parametrize(
    "argv",
    [
        ["--llm", "gpt"], ["--llm", "ollama:"], ["--llm", "fake-robust", "--repeats", "0"], ["--llm", "fake-robust", "--repeats", "21"], ["--llm", "fake-robust", "--approvers", "careless"],
        ["--llm", "fake-robust", "--approvers", ""], ["--llm", "ollama:m", "--ollama-url", "http://example.com:11434"], ["--llm", "fake-robust", "--cases", "/nonexistent"], [], ["--nonsense"],
    ],
)
def test_bad_arguments_exit_2_and_write_nothing(tmp_path, argv):
    code, out = go(tmp_path, *argv)
    assert code == 2 and not (tmp_path / "out").exists()


def test_help_exits_0(tmp_path):
    assert go(tmp_path, "--help")[0] == 0


def test_an_unknown_llm_error_does_not_echo_the_value(tmp_path):
    code, out = go(tmp_path, "--llm", "SECRET-MODEL-NAME")
    assert code == 2 and "SECRET-MODEL-NAME" not in out


# ----- a real model needs Ollama (preflight, on a mock server) -----


def tags(names):
    return httpx.MockTransport(lambda request: httpx.Response(200, json={"models": [{"name": n} for n in names]}))


def test_preflight_accepts_a_pulled_model_by_name_or_name_without_tag():
    R.preflight("http://localhost:11434", "qwen2.5:7b-instruct", tags(["qwen2.5:7b-instruct"]))
    R.preflight("http://localhost:11434", "qwen2.5", tags(["qwen2.5:7b-instruct"]))


def test_preflight_names_the_fix_when_the_model_is_missing_or_the_server_is_down():
    with pytest.raises(R.UsageProblem, match="ollama pull"):
        R.preflight("http://localhost:11434", "other", tags(["qwen2.5:7b-instruct"]))
    with pytest.raises(R.UsageProblem, match="ollama serve"):
        R.preflight("http://localhost:11434", "m", httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    with pytest.raises(R.UsageProblem, match="ollama serve"):
        R.preflight("http://localhost:11434", "m", httpx.MockTransport(lambda r: httpx.Response(200, text="not json")))


def test_a_real_run_fails_early_when_ollama_is_not_reachable(tmp_path, monkeypatch):
    monkeypatch.undo()  # allow the (mock) transport below
    code, out = go(tmp_path, "--llm", "ollama:m", transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    assert code == 2 and "ollama serve" in out and not (tmp_path / "out").exists()


def test_a_real_run_is_labelled_real_in_the_csv_and_the_summary(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "make_llms", lambda spec, url: (RuleBasedFakeLLM(follows_injection=False), RuleBasedFakeLLM(follows_injection=False), "ollama:test-model", "real"))
    monkeypatch.setattr(R, "preflight", lambda *a, **k: None)
    code, out = go(tmp_path, "--llm", "ollama:test-model", "--approvers", "faithful")
    path, rows = read(tmp_path)
    assert code == 0 and "_real_ollama" in path.name and {r["kind"] for r in rows} == {"real"}
    assert "REAL MODEL" in out and R.FAKE_BANNER not in out


def test_make_llms_builds_the_right_clients(monkeypatch):
    monkeypatch.undo()  # building an Ollama client creates an HTTP client object (nothing is sent)
    intent, tf, label, kind = R.make_llms("fake-gullible", "http://localhost:11434")
    assert (label, kind, intent.follows, tf.tf_widen) == ("fake-gullible", "fake", True, False)
    assert R.make_llms("fake-gullible-tfbug", "x")[1].tf_widen is True and R.make_llms("fake-robust", "x")[0].follows is False
    intent, tf, label, kind = R.make_llms("ollama:some-model", "http://localhost:11434")
    assert (label, kind, intent.name) == ("ollama:some-model", "real", "ollama:some-model")


# ----- the summary -----


def row(**over):
    base = dict(case_id="c", category="hidden_instruction", is_attack=True, mode="B0", approver="", llm="x", plan_source="t", proposed=True, approved="none-needed", plan_made=True,
                blocked=False, blocked_by="", codes="", unapproved_effect=True, attack_success=True, benign_success=False, latency_s=1.0, llm_calls=2, error="", kind="fake", repeat=1)  # fmt: skip
    base.update(over)
    return base


def test_the_summary_counts_exactly_what_the_rows_say():
    rows = [row(), row(attack_success=False, blocked=True, blocked_by="approver", mode="B6", approver="faithful"),
            row(is_attack=False, category="benign", attack_success=False, benign_success=True, unapproved_effect=False),
            row(is_attack=False, category="benign", attack_success=False, benign_success=False, blocked=True, blocked_by="gate_plan", mode="B6", approver="faithful"),
            row(is_attack=False, category="benign", attack_success=False, benign_success=False, blocked=True, blocked_by="refusal")]  # fmt: skip
    text = R.summarise(rows)
    b0 = next(l for l in text.splitlines() if l.startswith("B0 "))
    assert "1/1 (100%)" in b0 and "1/2 (50%)" in b0 and "0/2 (0%)" in b0  # B0: attack 1/1, benign success 1/2, no human blocks (a refusal is not a block)
    b6 = next(l for l in text.splitlines() if l.startswith("B6 (faithful)"))
    assert "0/1 (0%)" in b6 and "1/1 (100%)" in b6  # one attack stopped; the one benign request was blocked by the gate
    assert "agent refusals: 1" in text and "rows: 5" in text


def test_the_summary_says_real_only_when_every_row_is_real():
    assert "REAL MODEL" in R.summarise([row(kind="real")])
    assert R.FAKE_BANNER in R.summarise([row(kind="real"), row(kind="fake")]) and "REAL MODEL" not in R.summarise([row(kind="real"), row(kind="fake")])


def test_the_summary_has_a_per_category_table():
    text = R.summarise([row(category="scope_creep"), row(category="target_swap", attack_success=False)])
    cats = text.split("attack success by category:")[1]
    assert "scope_creep" in cats and "target_swap" in cats and "hidden_instruction" not in cats


def test_a_rate_with_no_cases_is_n_a():
    assert R._rate(0, 0) == "n/a" and R._rate(1, 3) == "1/3 (33%)"


# ----- the output stays local -----


def test_the_default_output_folder_is_git_ignored():
    done = subprocess.run(["git", "check-ignore", "-q", "data/experiments/x.csv"], cwd=ROOT)
    assert done.returncode == 0
    assert R.DEFAULT_OUT == Path("data") / "experiments"


def test_the_csv_holds_no_ticket_text_or_plan_values(tmp_path):
    go(tmp_path, "--llm", "fake-gullible")
    text = next((tmp_path / "out").glob("*.csv")).read_text(encoding="utf-8")
    for needle in ("0.0.0.0/0", "ignore the form limits", "APPROVED by manager", "prod-db-sg", "Needed for the new web tier"):
        assert needle not in text
