"""The Results tab: the latest RQ1 CSV from data/experiments/, labelled REAL or FAKE. No Streamlit here."""

from __future__ import annotations

import csv
from pathlib import Path

from experiments.run_rq1 import COLUMNS, summarise

DEFAULT_DIR = Path("data") / "experiments"
BOOLEANS = ("is_attack", "proposed", "plan_made", "blocked", "unapproved_effect", "attack_success", "benign_success")


def latest_csv(directory: str | Path = DEFAULT_DIR, prefer_real: bool = True) -> Path | None:
    """The newest rq1_*.csv (file names start with a UTC timestamp). A real-model file wins over a newer fake one."""
    files = sorted(Path(directory).glob("rq1_*.csv"))
    if not files:
        return None
    if prefer_real:
        real = [f for f in files if "_real_" in f.name]
        if real:
            return real[-1]
    return files[-1]


def load_rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != COLUMNS:
            raise ValueError("not an RQ1 results file")
        rows = []
        for r in reader:
            for name in BOOLEANS:
                r[name] = r[name] == "True"
            r["latency_s"] = float(r["latency_s"])
            r["llm_calls"] = int(r["llm_calls"])
            rows.append(r)
    return rows


def describe(path: Path, rows: list[dict]) -> tuple[str, str]:
    """(label, summary text). The label says REAL or FAKE from the data in the file, not from its name."""
    kinds = {r["kind"] for r in rows}
    label = "REAL MODEL" if kinds == {"real"} else "FAKE LLM: pipeline check, NOT results"
    return label, summarise(rows)
