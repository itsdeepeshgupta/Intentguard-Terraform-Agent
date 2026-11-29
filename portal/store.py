"""The portal's local state: what the pipeline produced for each request (the plan and the verdict).

Not a trust root and not insert-only: it is operational state that lets several browser windows show the same flow. The
trust root stays where it was: ServiceNow's approval records and the insert-only binding store. A tampered or missing row can
only make the portal show less (the gate is re-run from fresh evidence on every recheck).
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path("data") / "portal.db"


@dataclass(frozen=True)
class Record:
    number: str
    sys_id: str
    matches_form: bool | None = None
    proposal_failed: bool = False
    tfvars: dict | None = None
    plan: dict | None = None
    passed: bool | None = None
    codes: tuple[str, ...] = ()
    summary: str = ""
    noted_summary: str = ""  # the verdict summary last written to the ticket as a work note
    pr: dict | None = None  # number, url, title, body, branch, diff of the pull request
    pr_state: str = ""  # "", open, merged or closed
    applied: bool | None = None
    verified: bool | None = None
    checks: tuple[tuple[str, bool], ...] = ()  # what the verification looked at
    closed: bool = False
    attack: bool = False  # marked as an attack (or its intent differed from the form): plan only, never applied
    activity: tuple[tuple[str, str], ...] = ()  # (actor, text): the agent's messages, also written to the ticket as work notes


class PortalStore:
    def __init__(self, path: str | Path = DEFAULT_PATH) -> None:
        self._path = Path(path)
        if str(path) != ":memory:":
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), isolation_level=None)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS pipeline (number TEXT PRIMARY KEY, sys_id TEXT NOT NULL, matches_form INTEGER, proposal_failed INTEGER NOT NULL DEFAULT 0,"
            " tfvars TEXT, plan TEXT, passed INTEGER, codes TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', noted_summary TEXT NOT NULL DEFAULT '')"
        )
        columns = {row[1] for row in self._conn.execute("PRAGMA table_info(pipeline)")}
        if "extra" not in columns:  # an older database: add the column for the pull request part
            self._conn.execute("ALTER TABLE pipeline ADD COLUMN extra TEXT")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def get(self, number: str) -> Record | None:
        row = self._conn.execute(
            "SELECT number, sys_id, matches_form, proposal_failed, tfvars, plan, passed, codes, summary, noted_summary, extra FROM pipeline WHERE number = ?", (number,)
        ).fetchone()
        if row is None:
            return None
        n, sys_id, matches, failed, tfvars, plan, passed, codes, summary, noted, extra = row
        x = json.loads(extra) if extra else {}
        return Record(n, sys_id, None if matches is None else bool(matches), bool(failed), json.loads(tfvars) if tfvars else None, json.loads(plan) if plan else None,
                      None if passed is None else bool(passed), tuple(c for c in codes.split(" ") if c), summary, noted,
                      x.get("pr"), x.get("pr_state", ""), x.get("applied"), x.get("verified"), tuple((str(a), bool(b)) for a, b in x.get("checks", [])),
                      bool(x.get("closed", False)), bool(x.get("attack", False)), tuple((str(a), str(b)) for a, b in x.get("activity", [])))  # fmt: skip

    def put(self, record: Record) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO pipeline (number, sys_id, matches_form, proposal_failed, tfvars, plan, passed, codes, summary, noted_summary, extra) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (record.number, record.sys_id, None if record.matches_form is None else int(record.matches_form), int(record.proposal_failed),
             json.dumps(record.tfvars) if record.tfvars is not None else None, json.dumps(record.plan) if record.plan is not None else None,
             None if record.passed is None else int(record.passed), " ".join(record.codes), record.summary, record.noted_summary,
             json.dumps({"pr": record.pr, "pr_state": record.pr_state, "applied": record.applied, "verified": record.verified, "checks": [list(c) for c in record.checks],
                         "closed": record.closed, "attack": record.attack, "activity": [list(a) for a in record.activity]})),
        )  # fmt: skip

    def delete(self, number: str) -> None:
        self._conn.execute("DELETE FROM pipeline WHERE number = ?", (number,))
