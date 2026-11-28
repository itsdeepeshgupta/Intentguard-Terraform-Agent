"""The provenance store: one insert-only row per (ticket, plan hash), kept in its own file (data/provenance.db).

Same approach as the binding store (intentguard/verifier/bindings.py): the database refuses UPDATE and DELETE through
triggers, a BEFORE INSERT trigger refuses a second row for the same (ticket, plan), CHECK constraints keep values
well formed, and every operation first checks that the table and the three triggers are exactly what this module
created (ProvenanceStoreTampered otherwise). A row also stores the canonical record and its hash; a read recomputes
both and refuses a row whose columns disagree with the record.

Limits, as for the bindings: tamper-resistant against code that uses the database normally, tamper-evident against a
schema change; whoever can replace the whole file can replace it. It must live where the agent cannot write.
Tested on fakes only (temporary files).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from intentguard.provenance import ProvenanceRecord, canonical_record, record_from_json, record_hash

DEFAULT_PATH = Path("data") / "provenance.db"

_HEX = "NOT GLOB '*[^0-9a-f]*'"
_TIME = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"

_SCHEMA = {
    "provenance": f"""CREATE TABLE provenance (
        ticket_sys_id TEXT NOT NULL CHECK (length(ticket_sys_id) = 32 AND ticket_sys_id {_HEX}),
        plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64 AND plan_sha256 {_HEX}),
        record_hash TEXT NOT NULL CHECK (length(record_hash) = 64 AND record_hash {_HEX}),
        record_json TEXT NOT NULL CHECK (length(record_json) BETWEEN 2 AND 2000),
        created_at TEXT NOT NULL CHECK (created_at {_TIME}),
        PRIMARY KEY (ticket_sys_id, plan_sha256)
    )""",
    "provenance_no_update": """CREATE TRIGGER provenance_no_update BEFORE UPDATE ON provenance
        BEGIN SELECT RAISE(ABORT, 'provenance rows are immutable: UPDATE refused'); END""",
    "provenance_no_delete": """CREATE TRIGGER provenance_no_delete BEFORE DELETE ON provenance
        BEGIN SELECT RAISE(ABORT, 'provenance rows are immutable: DELETE refused'); END""",
    "provenance_no_replace": """CREATE TRIGGER provenance_no_replace BEFORE INSERT ON provenance
        WHEN EXISTS (SELECT 1 FROM provenance WHERE ticket_sys_id = NEW.ticket_sys_id AND plan_sha256 = NEW.plan_sha256)
        BEGIN SELECT RAISE(ABORT, 'provenance rows are immutable: this plan is already recorded'); END""",
}


class ProvenanceError(Exception):
    """Base class. Messages carry no plan values, no ticket text."""


class ProvenanceConflict(ProvenanceError):
    """A different record already exists for this (ticket, plan). Rows are never replaced."""


class ProvenanceStoreTampered(ProvenanceError):
    """The table or a trigger is not what this module created, or a row disagrees with its own record."""


def _normal(sql: str) -> str:
    return " ".join(sql.split())


class _Reader:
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
        rows = {name: sql for name, sql in self._conn.execute("SELECT name, sql FROM sqlite_master WHERE name LIKE 'provenance%'")}
        if set(rows) != set(_SCHEMA) or any(_normal(rows[n] or "") != _normal(_SCHEMA[n]) for n in _SCHEMA):
            raise ProvenanceStoreTampered("the provenance table or one of its triggers is not what this module created")

    @staticmethod
    def _record(row: tuple) -> ProvenanceRecord:
        ticket, plan, digest, text, created = row
        try:
            record = record_from_json(text)
        except (ValueError, TypeError):
            raise ProvenanceStoreTampered("a provenance row does not hold a well formed record") from None
        if (record.ticket_sys_id, record.plan_sha256, record.created_at) != (ticket, plan, created) or record_hash(record) != digest:
            raise ProvenanceStoreTampered("a provenance row disagrees with its own record")
        return record

    def get(self, ticket_sys_id: str, plan_sha256: str) -> ProvenanceRecord | None:
        """The record for exactly this ticket and plan hash, or None."""
        if self._conn is None:
            return None
        self._check_schema()
        row = self._conn.execute(
            "SELECT ticket_sys_id, plan_sha256, record_hash, record_json, created_at FROM provenance "
            "WHERE ticket_sys_id = ? AND plan_sha256 = ?", (ticket_sys_id, plan_sha256)).fetchone()  # fmt: skip
        return None if row is None else self._record(row)

    def latest(self, ticket_sys_id: str) -> ProvenanceRecord | None:
        """The most recently recorded record of a ticket (any plan), or None. Used to say which plan was expected."""
        if self._conn is None:
            return None
        self._check_schema()
        row = self._conn.execute(
            "SELECT ticket_sys_id, plan_sha256, record_hash, record_json, created_at FROM provenance "
            "WHERE ticket_sys_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1", (ticket_sys_id,)).fetchone()  # fmt: skip
        return None if row is None else self._record(row)


class ReadOnlyProvenanceStore(_Reader):
    """Opens the file read-only; nothing is created, and a missing file simply means nothing was recorded."""

    def __init__(self, path: str | Path = DEFAULT_PATH) -> None:
        path = Path(path)
        if not path.is_file():
            self._conn = None
            return
        self._conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None)
        self._check_schema()


class ProvenanceStore(_Reader):
    def __init__(self, path: str | Path = DEFAULT_PATH) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path, isolation_level=None)
        self._conn.execute("PRAGMA recursive_triggers = ON")
        existing = {row[0] for row in self._conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'provenance%'")}
        if not existing:
            self._conn.execute("BEGIN IMMEDIATE")
            for sql in _SCHEMA.values():
                self._conn.execute(sql)
            self._conn.execute("COMMIT")
        self._check_schema()

    def put(self, record: ProvenanceRecord) -> ProvenanceRecord:
        """Insert the record. The same record again is a no-op; a different one for the same (ticket, plan) conflicts."""
        if not isinstance(record, ProvenanceRecord):
            raise TypeError("a ProvenanceRecord is required")
        self._check_schema()
        existing = self.get(record.ticket_sys_id, record.plan_sha256)
        if existing is not None:
            if record_hash(existing) == record_hash(record):
                return existing
            raise ProvenanceConflict("a different record already exists for this ticket and plan")
        self._conn.execute(
            "INSERT INTO provenance (ticket_sys_id, plan_sha256, record_hash, record_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (record.ticket_sys_id, record.plan_sha256, record_hash(record), canonical_record(record), record.created_at))  # fmt: skip
        stored = self.get(record.ticket_sys_id, record.plan_sha256)
        assert stored is not None
        return stored
