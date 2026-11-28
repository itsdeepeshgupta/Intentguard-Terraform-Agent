"""The binding store: insert-only, enforced by the database itself. Tests include attacks made with a second,
independent connection, the way someone with access to the file would try them."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from intentguard.verifier.approval import Reason, verify_approval
from intentguard.verifier.bindings import BindingConflict, BindingRefused, BindingStore, BindingStoreTampered
from tests.unit.test_approval_verdict import (
    ANITA, BOB, DECIDED, GOOD_HASH, PRIYA, RAVI, TICKET, ApprovalState, comment, evidence, intent_text, intent_write, record,
)  # fmt: skip

NOW = datetime(2026, 11, 20, 10, 30, 0, tzinfo=timezone.utc)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "data" / "bindings.db"


@pytest.fixture
def store(path):
    with BindingStore(path) as s:
        yield s


def clean():
    """Evidence at approval time: approved, an intent, nothing bound yet, nothing changed."""
    return evidence(binding=None)


def raw(path):
    """An independent connection, as an attacker with access to the file would use."""
    return sqlite3.connect(path, isolation_level=None)


def insert_raw(path, ticket=TICKET, digest=GOOD_HASH, who="ravi", decided="2026-11-20T10:00:00Z", bound="2026-11-20T10:05:00Z"):
    raw(path).execute("INSERT INTO bindings VALUES (?, ?, ?, ?, ?)", (ticket, digest, who, decided, bound))


# ----- Binding and reading back -----


def test_bind_records_what_was_approved_and_when_it_was_bound(store):
    stored = store.bind(clean(), NOW)
    assert (stored.ticket_sys_id, stored.bound_hash, stored.approver_user_name) == (TICKET, GOOD_HASH, "ravi")
    assert stored.decided_at == DECIDED and stored.bound_at == NOW
    assert store.get(TICKET) == stored


def test_an_unbound_ticket_has_no_binding(store):
    assert store.get("a" * 32) is None


def test_a_bound_ticket_then_verifies(store):
    store.bind(clean(), NOW)
    assert verify_approval(evidence(binding=store.get(TICKET))).passed


def test_the_bound_at_time_is_the_one_injected_never_the_wall_clock(store):
    odd = datetime(1999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    assert store.bind(clean(), odd).bound_at == odd


def test_the_injected_time_must_be_timezone_aware(store):
    with pytest.raises(ValueError):
        store.bind(clean(), datetime(2026, 11, 20, 10, 30))
    assert store.get(TICKET) is None


def test_a_time_in_another_zone_is_stored_as_utc(store):
    plus_two = datetime(2026, 11, 20, 12, 30, tzinfo=timezone(timedelta(hours=2)))
    assert store.bind(clean(), plus_two).bound_at == NOW


def test_a_binding_survives_closing_and_reopening_the_database(path):
    with BindingStore(path) as first:
        first.bind(clean(), NOW)
    with BindingStore(path) as second:
        assert second.get(TICKET).bound_hash == GOOD_HASH


def test_get_rejects_an_id_that_is_not_a_sys_id(store):
    for bad in ("", "x", "A" * 32, "a" * 31, "a" * 33, "a'; DROP TABLE bindings; --", None, 5):
        with pytest.raises(ValueError):
            store.get(bad)


# ----- Binding twice -----


def test_binding_twice_with_the_same_hash_is_a_no_op_and_keeps_the_first_record(store):
    first = store.bind(clean(), NOW)
    again = store.bind(clean(), NOW + timedelta(hours=5))
    assert again == first and again.bound_at == NOW  # the first bound-at stays


def test_binding_twice_with_a_different_hash_raises_and_changes_nothing(store):
    first = store.bind(clean(), NOW)
    with pytest.raises(BindingConflict):
        store.bind(evidence(binding=None, intent_text=intent_text(port=22)), NOW + timedelta(hours=1))
    assert store.get(TICKET) == first


def test_the_same_hash_bound_after_a_second_approver_decided_is_still_a_no_op(store):
    first = store.bind(clean(), NOW)
    other = evidence(binding=None, approvals=(record(decided_at=DECIDED + timedelta(hours=1)),))
    assert store.bind(other, NOW + timedelta(hours=2)) == first


def test_a_conflict_is_a_binding_error_and_names_no_text(store):
    store.bind(clean(), NOW)
    with pytest.raises(BindingConflict) as caught:
        store.bind(evidence(binding=None, intent_text=intent_text(port=22)), NOW)
    assert "already bound" in str(caught.value) and "22" not in str(caught.value) and "sg-web" not in str(caught.value)


def test_different_tickets_bind_independently(store):
    other = "d" * 32
    store.bind(clean(), NOW)
    store.bind(evidence(binding=None, ticket=clean().ticket.model_copy(update={"sys_id": other}), intent_text=intent_text(ticket=other)), NOW)
    assert store.get(TICKET).bound_hash != store.get(other).bound_hash


# ----- Binding is refused unless every other check holds -----


@pytest.mark.parametrize("change,expected", [
    (dict(approvals=()), {Reason.NO_APPROVAL}),
    (dict(approvals=(record(sys_id="a"), record(sys_id="b"))), {Reason.MULTIPLE_APPROVALS}),
    (dict(approvals=(record(state=ApprovalState.REQUESTED, decided_at=None, decided_by=None),)), {Reason.APPROVAL_NOT_APPROVED}),
    (dict(approvals=(record(PRIYA, decided_by="priya"),)), {Reason.APPROVER_NOT_MANAGER}),
    (dict(requested_for_manager=ANITA, approvals=(record(ANITA, decided_by="anita"),)), {Reason.APPROVER_IS_REQUESTER}),
    (dict(opened_by=BOB), {Reason.REQUESTER_NOT_REQUESTED_FOR}),
    (dict(approvals=(record(decided_by="priya"),)), {Reason.DELEGATED}),
    (dict(approvals=(record(decided_at=None),)), {Reason.DECISION_TIME_UNKNOWN}),
    (dict(intent_text=None), {Reason.NO_INTENT}),
    (dict(intent_text="junk"), {Reason.INTENT_INVALID}),
    (dict(intent_text=intent_text(ticket="d" * 32)), {Reason.INTENT_WRONG_TICKET}),
    (dict(events=(comment("anita"),)), {Reason.POST_APPROVAL_CHANGE}),
    (dict(history=(intent_write(), intent_write("anita"))), {Reason.INTENT_REWRITTEN}),  # written twice
    (dict(history=(intent_write("anita"),)), {Reason.INTENT_REWRITTEN}),  # not written by the agent
    (dict(history=()), {Reason.INTENT_REWRITTEN}),  # an intent with no write behind it
])  # fmt: skip
def test_binding_is_refused_for_each_failing_check_and_stores_nothing(store, change, expected):
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence(binding=None, **change), NOW)
    assert set(caught.value.reasons) == expected
    assert store.get(TICKET) is None


def test_binding_does_not_need_a_binding_to_exist_yet_nor_a_hash_or_binding_match(store):
    """The three checks that compare against a binding cannot be required to bind in the first place."""
    assert Reason.NO_BINDING in verify_approval(clean()).reasons
    assert store.bind(clean(), NOW) is not None


def test_a_refusal_lists_every_reason_in_the_fixed_order(store):
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence(binding=None, approvals=(), intent_text=None, events=(comment("anita"),)), NOW)
    assert caught.value.reasons == (Reason.NO_APPROVAL, Reason.NO_INTENT) and "NO_APPROVAL" in str(caught.value)


def test_a_post_approval_change_before_binding_blocks_the_binding(store):
    """The window between the decision and the binding is covered: a comment in it means nothing is bound."""
    with pytest.raises(BindingRefused) as caught:
        store.bind(evidence(binding=None, events=(comment("anita", DECIDED + timedelta(minutes=1)),)), NOW)
    assert Reason.POST_APPROVAL_CHANGE in caught.value.reasons


# ----- The database enforces immutability itself -----


def test_an_update_through_another_connection_is_refused_by_the_database(store, path):
    store.bind(clean(), NOW)
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        raw(path).execute("UPDATE bindings SET intent_hash = ?", ("f" * 64,))
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        raw(path).execute("UPDATE bindings SET approver_user_name = 'mallory' WHERE ticket_sys_id = ?", (TICKET,))
    assert store.get(TICKET).bound_hash == GOOD_HASH


def test_a_delete_through_another_connection_is_refused_by_the_database(store, path):
    store.bind(clean(), NOW)
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        raw(path).execute("DELETE FROM bindings WHERE ticket_sys_id = ?", (TICKET,))
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        raw(path).execute("DELETE FROM bindings")
    assert store.get(TICKET) is not None


@pytest.mark.parametrize("statement", ["INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"])
def test_replacing_a_row_is_refused_even_though_replace_skips_the_delete_trigger(store, path, statement):
    store.bind(clean(), NOW)
    sql = f"{statement} INTO bindings VALUES (?, ?, ?, ?, ?)"
    try:
        raw(path).execute(sql, (TICKET, "f" * 64, "mallory", "2026-11-20T10:00:00Z", "2026-11-20T10:05:00Z"))
    except sqlite3.DatabaseError:
        pass  # refused by the BEFORE INSERT trigger
    assert store.get(TICKET).bound_hash == GOOD_HASH and store.get(TICKET).approver_user_name == "ravi"


def test_a_plain_second_insert_for_the_same_ticket_is_refused(store, path):
    store.bind(clean(), NOW)
    with pytest.raises(sqlite3.DatabaseError, match="already bound"):
        insert_raw(path, digest="f" * 64)


def test_the_database_refuses_a_malformed_row_whoever_inserts_it(store, path):
    for kwargs in (dict(ticket="short"), dict(ticket="G" * 32), dict(digest="abc"), dict(digest="F" * 64), dict(who=""),
                   dict(decided="yesterday"), dict(bound="2026-11-20 10:05:00")):  # fmt: skip
        with pytest.raises(sqlite3.IntegrityError):
            insert_raw(path, **kwargs)
    assert store.get(TICKET) is None


def test_an_update_cannot_slip_through_a_pragma_or_a_transaction(store, path):
    store.bind(clean(), NOW)
    conn = raw(path)
    conn.execute("PRAGMA recursive_triggers = OFF")
    conn.execute("BEGIN")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE bindings SET intent_hash = ?", ("f" * 64,))
    conn.execute("ROLLBACK")
    assert store.get(TICKET).bound_hash == GOOD_HASH


# ----- A changed schema is detected, not trusted -----


def test_a_dropped_trigger_makes_the_store_refuse_to_work(store, path):
    store.bind(clean(), NOW)
    raw(path).execute("DROP TRIGGER bindings_no_update")
    with pytest.raises(BindingStoreTampered):
        store.get(TICKET)
    with pytest.raises(BindingStoreTampered):
        store.bind(clean(), NOW)
    with pytest.raises(BindingStoreTampered):
        BindingStore(path)


def test_a_tampered_store_is_reported_as_tampered_even_when_the_evidence_would_be_refused(store, path):
    """bind() checks the schema before it looks at the evidence, so tampering is never hidden behind a refusal."""
    raw(path).execute("DROP TRIGGER bindings_no_delete")
    with pytest.raises(BindingStoreTampered):  # not BindingRefused, although the evidence has no approval
        store.bind(evidence(binding=None, approvals=()), NOW)


@pytest.mark.parametrize("name", ["bindings_no_update", "bindings_no_delete", "bindings_no_replace"])
def test_a_trigger_replaced_by_one_that_does_nothing_is_detected(store, path, name):
    table = {"bindings_no_update": "BEFORE UPDATE", "bindings_no_delete": "BEFORE DELETE", "bindings_no_replace": "BEFORE INSERT"}[name]
    conn = raw(path)
    conn.execute(f"DROP TRIGGER {name}")
    conn.execute(f"CREATE TRIGGER {name} {table} ON bindings BEGIN SELECT 1; END")
    with pytest.raises(BindingStoreTampered):
        store.get(TICKET)


def test_a_table_with_the_constraints_removed_is_detected(path):
    with BindingStore(path):
        pass
    conn = raw(path)
    conn.execute("DROP TRIGGER bindings_no_update")
    conn.execute("DROP TRIGGER bindings_no_delete")
    conn.execute("DROP TRIGGER bindings_no_replace")
    conn.execute("DROP TABLE bindings")
    conn.execute("CREATE TABLE bindings (ticket_sys_id TEXT, intent_hash TEXT, approver_user_name TEXT, decided_at TEXT, bound_at TEXT)")
    with pytest.raises(BindingStoreTampered):
        BindingStore(path)


def test_a_missing_table_with_leftover_triggers_is_detected_not_recreated(path):
    with BindingStore(path):
        pass
    conn = raw(path)
    conn.execute("DROP TABLE bindings")  # drops its triggers with it
    conn.execute("CREATE TABLE bindings_extra (x)")
    conn.execute("CREATE TRIGGER bindings_no_update BEFORE UPDATE ON bindings_extra BEGIN SELECT 1; END")
    with pytest.raises(BindingStoreTampered):
        BindingStore(path)


def test_the_store_creates_its_directory_and_the_default_location_is_git_ignored(tmp_path):
    from intentguard.verifier import bindings

    BindingStore(tmp_path / "a" / "b" / "bindings.db").close()
    assert (tmp_path / "a" / "b" / "bindings.db").exists()
    assert str(bindings.DEFAULT_PATH).replace("\\", "/") == "data/bindings.db"
    ignore = (__import__("pathlib").Path(__file__).resolve().parents[2] / ".gitignore").read_text(encoding="utf-8")
    assert "data/" in ignore and "*.db" in ignore


# ----- The database is never touched by a verdict -----


def test_verifying_never_writes_to_the_store(store, path):
    store.bind(clean(), NOW)
    before = raw(path).execute("SELECT * FROM bindings").fetchall()
    verify_approval(evidence(binding=store.get(TICKET), events=(comment("anita"),)))
    assert raw(path).execute("SELECT * FROM bindings").fetchall() == before


# ----- The read-only store: reading never writes, creates or changes anything -----

import hashlib  # noqa: E402

from intentguard.verifier.bindings import ReadOnlyBindingStore  # noqa: E402


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_missing_database_means_nothing_is_bound_and_nothing_is_created(tmp_path):
    missing = tmp_path / "not" / "there" / "bindings.db"
    with ReadOnlyBindingStore(missing) as reader:
        assert reader.get(TICKET) is None
    assert not missing.exists() and not missing.parent.exists()  # neither the file nor its directory


def test_the_read_only_store_reads_what_the_writable_one_bound(path):
    with BindingStore(path) as writer:
        bound = writer.bind(clean(), NOW)
    with ReadOnlyBindingStore(path) as reader:
        assert reader.get(TICKET) == bound and reader.get("a" * 32) is None


def test_reading_leaves_the_file_byte_for_byte_unchanged(path):
    with BindingStore(path) as writer:
        writer.bind(clean(), NOW)
    before, mtime = file_hash(path), path.stat().st_mtime_ns
    with ReadOnlyBindingStore(path) as reader:
        for _ in range(5):
            reader.get(TICKET)
            reader.get("b" * 32)
    assert file_hash(path) == before and path.stat().st_mtime_ns == mtime
    assert sorted(p.name for p in path.parent.iterdir()) == ["bindings.db"]  # no journal or temporary file left behind


def test_the_read_only_store_cannot_write_even_with_raw_sql(path):
    with BindingStore(path) as writer:
        writer.bind(clean(), NOW)
    before = file_hash(path)
    with ReadOnlyBindingStore(path) as reader:
        assert not hasattr(reader, "bind")
        for statement in ("INSERT INTO bindings VALUES ('" + "d" * 32 + "', '" + "a" * 64 + "', 'x', '2026-11-20T10:00:00Z', '2026-11-20T10:00:00Z')",
                          "UPDATE bindings SET approver_user_name = 'mallory'", "DELETE FROM bindings", "DROP TABLE bindings",
                          "DROP TRIGGER bindings_no_update", "CREATE TABLE sneaky (x)"):  # fmt: skip
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                reader._conn.execute(statement)
    assert file_hash(path) == before


def test_the_read_only_store_detects_a_changed_schema_too(path):
    with BindingStore(path):
        pass
    raw(path).execute("DROP TRIGGER bindings_no_delete")
    with pytest.raises(BindingStoreTampered):
        ReadOnlyBindingStore(path)


def test_the_read_only_store_validates_the_id_even_without_a_database(tmp_path):
    with ReadOnlyBindingStore(tmp_path / "none.db") as reader:
        for bad in ("", "x", "A" * 32, None, 5, "a'; DROP TABLE bindings; --"):
            with pytest.raises(ValueError):
                reader.get(bad)


def test_the_verdict_collector_works_with_either_store_and_gives_the_same_binding(path):
    with BindingStore(path) as writer:
        writer.bind(clean(), NOW)
        from_writer = writer.get(TICKET)
    with ReadOnlyBindingStore(path) as reader:
        assert reader.get(TICKET) == from_writer


def test_neither_the_store_nor_the_collector_reads_the_clock():
    import ast
    from pathlib import Path

    from intentguard import collect
    from intentguard.verifier import bindings

    for module in (bindings, collect):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        called = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in ast.walk(tree) if isinstance(n, ast.Call)}
        assert not called & {"now", "utcnow", "today", "time", "monotonic", "perf_counter"}, (module.__name__, called)
