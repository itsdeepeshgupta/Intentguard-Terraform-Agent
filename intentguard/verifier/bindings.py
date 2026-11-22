"""The binding store: what was approved, written once, never changed.

One row per ticket: the ticket sys_id, the hash of the approved intent, the approver's user name, the decision time
and the time it was bound (injected by the caller, never read from the clock). The table is INSERT-ONLY and the
database itself enforces it: triggers abort every UPDATE and DELETE, and a BEFORE INSERT trigger stops an insert
for a ticket that already has a row, because INSERT OR REPLACE would otherwise delete the old row without firing
the DELETE trigger. CHECK constraints keep the values well formed.

Every operation first checks that the table and the three triggers are exactly what this module created; if
someone dropped or replaced a trigger, the store refuses to work (BindingStoreTampered) instead of trusting itself.

Limits, stated plainly: this is tamper-resistant against code that uses the database normally and tamper-evident
against a schema change. Someone who can replace the whole file can still replace it. The store lives outside the
ticket system on purpose, and the file is git-ignored (data/, *.db).
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from intentguard.intent import intent_hash, parse_intent_json
from intentguard.verifier.approval import ApprovalEvidence, Binding, Reason, make_verdict, reasons_for
from intentguard.ticket_source import ApprovalState

DEFAULT_PATH = Path("data") / "bindings.db"

_HEX = "NOT GLOB '*[^0-9a-f]*'"
_TIME = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"
_SYS_ID = re.compile(r"[0-9a-f]{32}")

_SCHEMA = {
    "bindings": f"""CREATE TABLE bindings (
        ticket_sys_id TEXT PRIMARY KEY CHECK (length(ticket_sys_id) = 32 AND ticket_sys_id {_HEX}),
        intent_hash TEXT NOT NULL CHECK (length(intent_hash) = 64 AND intent_hash {_HEX}),
        approver_user_name TEXT NOT NULL CHECK (length(approver_user_name) BETWEEN 1 AND 200),
        decided_at TEXT NOT NULL CHECK (decided_at {_TIME}),
        bound_at TEXT NOT NULL CHECK (bound_at {_TIME})
    )""",
    "bindings_no_update": """CREATE TRIGGER bindings_no_update BEFORE UPDATE ON bindings
        BEGIN SELECT RAISE(ABORT, 'bindings are immutable: UPDATE refused'); END""",
    "bindings_no_delete": """CREATE TRIGGER bindings_no_delete BEFORE DELETE ON bindings
        BEGIN SELECT RAISE(ABORT, 'bindings are immutable: DELETE refused'); END""",
    "bindings_no_replace": """CREATE TRIGGER bindings_no_replace BEFORE INSERT ON bindings
        WHEN EXISTS (SELECT 1 FROM bindings WHERE ticket_sys_id = NEW.ticket_sys_id)
        BEGIN SELECT RAISE(ABORT, 'bindings are immutable: this ticket is already bound'); END""",
}


class BindingError(Exception):
    """Base class. Messages carry reason codes and ids, never ticket text."""


class BindingRefused(BindingError):
    """The checks that must hold at binding time do not all hold. `reasons` says which."""

    def __init__(self, reasons: tuple[Reason, ...]) -> None:
        super().__init__("not bound: " + ", ".join(r.value for r in reasons))
        self.reasons = reasons


class BindingConflict(BindingError):
    """The ticket is already bound to a different intent. A binding is never replaced."""


class BindingStoreTampered(BindingError):
    """The table or a trigger is not what this module created."""


def _format(moment: datetime) -> str:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _normal(sql: str) -> str:
    return " ".join(sql.split())


class _Reader:
    """What reading needs: the schema check and get(). Shared by the store that may write and the one that cannot."""

    _conn: sqlite3.Connection | None

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _check_schema(self) -> None:
        if self._conn is None:
            return
        rows = {name: sql for name, sql in self._conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE name LIKE 'bindings%'")}  # fmt: skip
        if set(rows) != set(_SCHEMA) or any(_normal(rows[n] or "") != _normal(_SCHEMA[n]) for n in _SCHEMA):
            raise BindingStoreTampered("the binding table or one of its triggers is not what this module created")

    def get(self, ticket_sys_id: str) -> Binding | None:
        if not isinstance(ticket_sys_id, str) or not _SYS_ID.fullmatch(ticket_sys_id):
            raise ValueError("ticket_sys_id must be 32 lowercase hex characters")
        if self._conn is None:  # no database file: nothing was ever bound
            return None
        self._check_schema()
        row = self._conn.execute(
            "SELECT ticket_sys_id, intent_hash, approver_user_name, decided_at, bound_at FROM bindings WHERE ticket_sys_id = ?",
            (ticket_sys_id,)).fetchone()  # fmt: skip
        if row is None:
            return None
        return Binding(row[0], row[1], row[2], _parse(row[3]), _parse(row[4]))


class ReadOnlyBindingStore(_Reader):
    """Reads the bindings and can never change anything: the database is opened read-only, nothing is created (not the
    directory, not the file, not the schema), and a missing file simply means that nothing is bound. This is what a
    plain verification uses, so that verifying writes nothing at all."""

    def __init__(self, path: str | Path = DEFAULT_PATH) -> None:
        path = Path(path)
        if not path.is_file():
            self._conn = None
            return
        self._conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None)
        self._check_schema()


class BindingStore(_Reader):
    def __init__(self, path: str | Path = DEFAULT_PATH) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path, isolation_level=None)
        self._conn.execute("PRAGMA recursive_triggers = ON")
        existing = {row[0] for row in self._conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'bindings%'")}
        if not existing:
            self._conn.execute("BEGIN IMMEDIATE")
            for sql in _SCHEMA.values():
                self._conn.execute(sql)
            self._conn.execute("COMMIT")
        self._check_schema()

    def bind(self, evidence: ApprovalEvidence, now: datetime) -> Binding:
        """Record what was approved, if every check other than the binding ones holds.

        Raises BindingRefused (with the reasons) otherwise. A ticket already bound to the same intent is a no-op
        and returns the stored binding; bound to a different intent it raises BindingConflict. `now` is injected.
        """
        stamp = _format(now)
        self._check_schema()
        reasons = reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH}
        if reasons:
            raise BindingRefused(make_verdict(reasons).reasons)
        (record,) = evidence.approvals  # no reason applies, so there is exactly one approved record with a time
        assert record.state is ApprovalState.APPROVED and record.decided_at is not None
        digest = intent_hash(parse_intent_json(evidence.intent_text or ""))
        existing = self.get(evidence.ticket.sys_id)
        if existing is not None:
            if existing.bound_hash == digest:
                return existing
            raise BindingConflict("the ticket is already bound to a different intent")
        self._conn.execute(
            "INSERT INTO bindings (ticket_sys_id, intent_hash, approver_user_name, decided_at, bound_at) VALUES (?, ?, ?, ?, ?)",
            (evidence.ticket.sys_id, digest, record.approver.user_name, _format(record.decided_at), stamp))  # fmt: skip
        stored = self.get(evidence.ticket.sys_id)
        assert stored is not None
        return stored
