"""The insert-only provenance store: temporary files only, tested on fakes only."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from intentguard import provenance as P
from intentguard import provenance_store as S
from intentguard.provenance_store import ProvenanceConflict, ProvenanceStore, ProvenanceStoreTampered, ReadOnlyProvenanceStore

TICKET = "ab" * 16
INTENT = "cd" * 32
COMMIT = "1234567890abcdef1234567890abcdef12345678"
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


def record(plan=None, ticket=TICKET, commit=COMMIT, at=NOW):
    return P.build_record(ticket_sys_id=ticket, intent_hash=INTENT, plan_json=plan or {"a": 1}, commit_sha=commit, tfvars_bytes=b"v", terraform_version="1.17.2", target="localstack", created_at=at)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "data" / "provenance.db"


def raw(path):
    return sqlite3.connect(path, isolation_level=None)


def test_put_and_get_round_trip(path):
    r = record()
    with ProvenanceStore(path) as store:
        assert store.get(TICKET, r.plan_sha256) is None
        assert store.put(r) == r
        assert store.get(TICKET, r.plan_sha256) == r


def test_the_same_record_again_is_a_no_op(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
        assert store.put(r) == r
        assert store._conn.execute("SELECT count(*) FROM provenance").fetchone()[0] == 1


def test_a_different_record_for_the_same_ticket_and_plan_conflicts_and_changes_nothing(path):
    r = record()
    other = record(commit="9" * 40)
    assert other.plan_sha256 == r.plan_sha256 and other != r
    with ProvenanceStore(path) as store:
        store.put(r)
        with pytest.raises(ProvenanceConflict):
            store.put(other)
        assert store.get(TICKET, r.plan_sha256) == r


def test_one_ticket_may_have_several_plans_and_latest_is_the_newest(path):
    first, second = record({"a": 1}, at=NOW), record({"a": 2}, at=NOW + timedelta(minutes=1))
    with ProvenanceStore(path) as store:
        store.put(second)
        store.put(first)  # inserted later but recorded earlier
        assert store.latest(TICKET) == second
        assert store.get(TICKET, first.plan_sha256) == first and store.get(TICKET, second.plan_sha256) == second


def test_latest_breaks_a_tie_by_insertion_order(path):
    a, b = record({"a": 1}), record({"a": 2})
    with ProvenanceStore(path) as store:
        store.put(a)
        store.put(b)
        assert store.latest(TICKET) == b


def test_rows_are_per_ticket(path):
    mine, theirs = record(), record(ticket="ff" * 16)
    with ProvenanceStore(path) as store:
        store.put(mine)
        assert store.get("ff" * 16, mine.plan_sha256) is None and store.latest("ff" * 16) is None
        store.put(theirs)
        assert store.latest(TICKET) == mine and store.latest("ff" * 16) == theirs


def test_only_a_record_can_be_stored(path):
    with ProvenanceStore(path) as store:
        for bad in (None, {}, "x", 5):
            with pytest.raises(TypeError):
                store.put(bad)


# ----- the database itself refuses changes -----


def test_update_and_delete_are_refused_by_the_database(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
        with pytest.raises(sqlite3.DatabaseError):
            store._conn.execute("UPDATE provenance SET record_hash = ?", ("0" * 64,))
        with pytest.raises(sqlite3.DatabaseError):
            store._conn.execute("DELETE FROM provenance")
        assert store.get(TICKET, r.plan_sha256) == r


def test_replace_and_duplicate_inserts_are_refused_by_the_database(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
        row = store._conn.execute("SELECT * FROM provenance").fetchone()
        for verb in ("INSERT OR REPLACE", "INSERT OR IGNORE", "INSERT"):
            with pytest.raises(sqlite3.DatabaseError):
                store._conn.execute(f"{verb} INTO provenance VALUES (?, ?, ?, ?, ?)", row)
        assert store._conn.execute("SELECT count(*) FROM provenance").fetchone()[0] == 1


@pytest.mark.parametrize(
    "values",
    [("A" * 32, "0" * 64, "0" * 64, "{}", "2026-11-28T12:00:00Z"), (TICKET, "g" * 64, "0" * 64, "{}", "2026-11-28T12:00:00Z"), (TICKET, "0" * 63, "0" * 64, "{}", "2026-11-28T12:00:00Z"),
     (TICKET, "0" * 64, "0" * 64, "{}", "yesterday"), (TICKET, "0" * 64, "0" * 64, "x" * 2001, "2026-11-28T12:00:00Z"), (TICKET, "0" * 64, None, "{}", "2026-11-28T12:00:00Z")],
)
def test_check_constraints_refuse_malformed_values(path, values):
    with ProvenanceStore(path) as store:
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute("INSERT INTO provenance VALUES (?, ?, ?, ?, ?)", values)


# ----- schema tampering -----


def tamper(path, *statements):
    conn = raw(path)
    for sql in statements:
        conn.execute(sql)
    conn.close()


@pytest.mark.parametrize(
    "statement",
    [
        "DROP TRIGGER provenance_no_update",
        "DROP TRIGGER provenance_no_delete",
        "DROP TRIGGER provenance_no_replace",
        "DROP TRIGGER provenance_no_update; CREATE TRIGGER provenance_no_update BEFORE UPDATE ON provenance BEGIN SELECT 1; END",
        "CREATE TRIGGER provenance_extra BEFORE INSERT ON provenance BEGIN SELECT 1; END",
    ],
)
def test_a_changed_schema_is_refused_by_every_class_and_operation(path, statement):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
    conn = raw(path)
    conn.executescript(statement)
    conn.close()
    with pytest.raises(ProvenanceStoreTampered):
        ProvenanceStore(path)
    with pytest.raises(ProvenanceStoreTampered):
        ReadOnlyProvenanceStore(path)


def test_a_schema_change_after_opening_is_noticed_on_the_next_operation(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
        store._conn.execute("DROP TRIGGER provenance_no_delete")
        for call in (lambda: store.get(TICKET, r.plan_sha256), lambda: store.latest(TICKET), lambda: store.put(record({"b": 2}))):
            with pytest.raises(ProvenanceStoreTampered):
                call()


def test_a_table_with_a_weaker_definition_is_refused(path):
    with ProvenanceStore(path):
        pass
    conn = raw(path)
    conn.executescript(
        "DROP TRIGGER provenance_no_update; DROP TRIGGER provenance_no_delete; DROP TRIGGER provenance_no_replace; DROP TABLE provenance;"
        "CREATE TABLE provenance (ticket_sys_id TEXT, plan_sha256 TEXT, record_hash TEXT, record_json TEXT, created_at TEXT);"
    )
    conn.close()
    with pytest.raises(ProvenanceStoreTampered):
        ProvenanceStore(path)


def forge_row(path, column, value):
    """Change one column the way an attacker with schema rights would: drop the trigger, edit, put the trigger back."""
    conn = raw(path)
    conn.execute("DROP TRIGGER provenance_no_update")
    conn.execute(f"UPDATE provenance SET {column} = ?", (value,))
    conn.execute(S._SCHEMA["provenance_no_update"])
    conn.close()


@pytest.mark.parametrize(
    "column,value",
    [("record_hash", "0" * 64), ("created_at", "2026-01-01T00:00:00Z"), ("plan_sha256", "9" * 64), ("ticket_sys_id", "ff" * 16), ("record_json", "{}"), ("record_json", "not json")],
)
def test_a_row_that_disagrees_with_its_own_record_is_refused_on_read(path, column, value):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
    forge_row(path, column, value)
    with ProvenanceStore(path) as store, pytest.raises(ProvenanceStoreTampered):
        store.latest(r.ticket_sys_id if column != "ticket_sys_id" else value)
    with ReadOnlyProvenanceStore(path) as ro, pytest.raises(ProvenanceStoreTampered):
        ro.latest(r.ticket_sys_id if column != "ticket_sys_id" else value)


def test_a_forged_row_with_a_consistent_record_hash_but_other_json_is_refused(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
    other = record(commit="9" * 40)
    forge_row(path, "record_json", P.canonical_record(other))  # the hash column still belongs to the old record
    with ProvenanceStore(path) as store, pytest.raises(ProvenanceStoreTampered):
        store.get(TICKET, r.plan_sha256)


# ----- the read-only reader -----


def test_a_missing_file_means_nothing_recorded_and_nothing_is_created(path):
    with ReadOnlyProvenanceStore(path) as ro:
        assert ro.get(TICKET, "0" * 64) is None and ro.latest(TICKET) is None
    assert not path.exists() and not path.parent.exists()


def test_the_read_only_reader_reads_but_cannot_write(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
    with ReadOnlyProvenanceStore(path) as ro:
        assert ro.get(TICKET, r.plan_sha256) == r and ro.latest(TICKET) == r
        assert not hasattr(ro, "put")
        with pytest.raises(sqlite3.OperationalError):
            ro._conn.execute("INSERT INTO provenance VALUES (?, ?, ?, ?, ?)", (TICKET, "1" * 64, "2" * 64, "{}", "2026-11-28T12:00:00Z"))


def test_a_reopened_store_keeps_its_rows(path):
    r = record()
    with ProvenanceStore(path) as store:
        store.put(r)
    with ProvenanceStore(path) as again:
        assert again.get(TICKET, r.plan_sha256) == r
        again.put(record({"b": 2}))
        assert again._conn.execute("SELECT count(*) FROM provenance").fetchone()[0] == 2
