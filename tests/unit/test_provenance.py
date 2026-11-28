"""Provenance records: pure functions, tested on fakes only."""

import copy
import dataclasses
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from intentguard import provenance as P

PLAN = json.loads((Path(__file__).resolve().parent.parent / "fixtures" / "plans" / "benign.json").read_text(encoding="utf-8"))
TICKET = "ab" * 16
INTENT = "cd" * 32
COMMIT = "1234567890abcdef1234567890abcdef12345678"
TFVARS = b'{"sg_name": "web-sg"}\n'
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


def build(**over):
    kw = dict(ticket_sys_id=TICKET, intent_hash=INTENT, plan_json=PLAN, commit_sha=COMMIT, tfvars_bytes=TFVARS, terraform_version="1.17.2", target="localstack", created_at=NOW)
    kw.update(over)
    return P.build_record(**kw)


def check(record=None, **over):
    kw = dict(record=record or build(), evidence_binding_hash=INTENT, plan_json=PLAN, commit_sha=COMMIT, tfvars_bytes=TFVARS, ticket_sys_id=TICKET)
    kw.update(over)
    return P.check_record(**kw)


# ----- the record -----


def test_a_record_holds_what_was_given_and_hashes():
    r = build()
    assert (r.ticket_sys_id, r.intent_hash, r.commit_sha, r.terraform_version, r.target) == (TICKET, INTENT, COMMIT, "1.17.2", "localstack")
    assert r.plan_sha256 == P.plan_sha256(PLAN) and r.tfvars_sha256 == P.sha256_hex(TFVARS) and r.created_at == "2026-11-28T12:00:00Z"


def test_the_canonical_form_is_stable_sorted_and_compact():
    text = P.canonical_record(build())
    assert text == json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))
    assert list(json.loads(text)) == sorted(json.loads(text))
    assert P.record_hash(build()) == P.record_hash(build()) and len(P.record_hash(build())) == 64


def test_golden_canonical_form():
    r = P.ProvenanceRecord(TICKET, INTENT, "ef" * 32, COMMIT, "01" * 32, "1.17.2", "localstack", "2026-11-28T12:00:00Z")
    assert P.canonical_record(r) == (
        '{"commit_sha":"1234567890abcdef1234567890abcdef12345678","created_at":"2026-11-28T12:00:00Z",'
        f'"intent_hash":"{INTENT}","plan_sha256":"{"ef" * 32}","target":"localstack","terraform_version":"1.17.2",'
        f'"tfvars_sha256":"{"01" * 32}","ticket_sys_id":"{TICKET}"' + "}"
    )


@pytest.mark.parametrize(
    "field,other",
    [("ticket_sys_id", "ff" * 16), ("intent_hash", "ee" * 32), ("commit_sha", "9" * 40), ("terraform_version", "1.5.0"), ("target", "aws"), ("created_at", NOW + timedelta(seconds=1))],
)
def test_every_field_changes_the_record_hash(field, other):
    assert P.record_hash(build(**{field: other})) != P.record_hash(build())


def test_the_plan_and_the_tfvars_change_the_record_hash():
    other = copy.deepcopy(PLAN)
    other["format_version"] = "1.1"
    assert P.record_hash(build(plan_json=other)) != P.record_hash(build())
    assert P.record_hash(build(tfvars_bytes=TFVARS + b" ")) != P.record_hash(build())


@pytest.mark.parametrize(
    "over",
    [dict(ticket_sys_id="AB" * 16), dict(ticket_sys_id="ab" * 15), dict(intent_hash="cd" * 31), dict(intent_hash="g" * 64), dict(commit_sha="1234"), dict(commit_sha="A" * 40),
     dict(commit_sha="zz" * 20), dict(terraform_version=""), dict(terraform_version="1.17 2"), dict(terraform_version="x" * 41), dict(target="prod"), dict(target=""),
     dict(created_at=datetime(2026, 1, 1)), dict(plan_json=float("nan")), dict(plan_json={"a": object()}), dict(tfvars_bytes="text"), dict(tfvars_bytes=None)],
)
def test_a_malformed_input_is_refused(over):
    with pytest.raises((ValueError, TypeError)):
        build(**over)


def test_a_sha256_commit_is_accepted():
    assert build(commit_sha="a" * 64).commit_sha == "a" * 64


def test_the_record_is_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        build().commit_sha = "0" * 40


def test_a_record_cannot_be_made_malformed_by_replace():
    with pytest.raises(ValueError):
        dataclasses.replace(build(), commit_sha="nope")


def test_the_plan_hash_ignores_key_order_and_whitespace_but_not_content():
    a = {"x": 1, "y": [1, 2]}
    assert P.plan_sha256(a) == P.plan_sha256({"y": [1, 2], "x": 1})
    assert P.plan_sha256(a) != P.plan_sha256({"x": 1, "y": [2, 1]}) and P.plan_sha256(a) != P.plan_sha256({"x": 1, "y": [1, 2], "z": None})


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), {"a": {1, 2}}, object(), {"a": b"x"}])
def test_a_plan_that_is_not_json_data_has_no_hash(bad):
    assert P.plan_sha256(bad) is None


def test_tfvars_hash_needs_bytes():
    assert P.tfvars_sha256(b"") == P.sha256_hex(b"") and P.tfvars_sha256(bytearray(b"a")) == P.sha256_hex(b"a")
    assert P.tfvars_sha256("a") is None and P.tfvars_sha256(None) is None


def test_record_from_json_round_trips_and_is_strict():
    r = build()
    assert P.record_from_json(P.canonical_record(r)) == r
    data = json.loads(P.canonical_record(r))
    for bad in (
        json.dumps({**data, "extra": "x"}), json.dumps({k: v for k, v in data.items() if k != "target"}), json.dumps(data, indent=2),
        json.dumps(data, sort_keys=False), "[]", "null", "not json", json.dumps({**data, "commit_sha": 5}),
    ):
        with pytest.raises(ValueError):  # always the module's own refusal, never an accident of TypeError
            P.record_from_json(bad)


# ----- check_record: every code -----


def test_a_matching_presentation_has_no_codes():
    assert check() == []


def test_plan_mismatch():
    other = copy.deepcopy(PLAN)
    other["resource_changes"][0]["change"]["actions"] = ["delete"]
    assert check(plan_json=other) == [P.PROV_PLAN_MISMATCH]


def test_plan_mismatch_for_a_plan_that_is_not_json_data():
    assert check(plan_json={"a": object()}) == [P.PROV_PLAN_MISMATCH]
    assert check(plan_json=None) == [P.PROV_PLAN_MISMATCH]


def test_intent_mismatch_including_nothing_bound():
    assert check(evidence_binding_hash="ee" * 32) == [P.PROV_INTENT_MISMATCH]
    assert check(evidence_binding_hash=None) == [P.PROV_INTENT_MISMATCH]
    assert check(evidence_binding_hash=5) == [P.PROV_INTENT_MISMATCH]


def test_commit_mismatch_including_missing_and_odd_values():
    assert check(commit_sha="9" * 40) == [P.PROV_COMMIT_MISMATCH]
    assert check(commit_sha=COMMIT.upper()) == [P.PROV_COMMIT_MISMATCH]
    assert check(commit_sha=COMMIT + " ") == [P.PROV_COMMIT_MISMATCH]
    assert check(commit_sha=None) == [P.PROV_COMMIT_MISMATCH] and check(commit_sha=123) == [P.PROV_COMMIT_MISMATCH]


def test_tfvars_mismatch_including_missing_and_odd_values():
    assert check(tfvars_bytes=TFVARS + b"\n") == [P.PROV_TFVARS_MISMATCH]
    assert check(tfvars_bytes=None) == [P.PROV_TFVARS_MISMATCH] and check(tfvars_bytes=TFVARS.decode()) == [P.PROV_TFVARS_MISMATCH]


def test_ticket_mismatch_a_record_from_another_ticket():
    other = build(ticket_sys_id="ff" * 16)
    assert check(other) == [P.PROV_TICKET_MISMATCH]


def test_the_ticket_check_is_skipped_only_when_no_ticket_is_given():
    other = build(ticket_sys_id="ff" * 16)
    assert check(other, ticket_sys_id=None) == []


@pytest.mark.parametrize("bad", [None, {}, "record", 5, object(), [], {"ticket_sys_id": TICKET}])
def test_a_malformed_record_gives_only_prov_malformed(bad):
    assert P.check_record(bad, INTENT, PLAN, COMMIT, TFVARS, TICKET) == [P.PROV_MALFORMED]


def test_a_record_made_malformed_by_bypassing_the_freeze_is_malformed():
    r = build()
    object.__setattr__(r, "plan_sha256", "nope")
    assert P.check_record(r, INTENT, PLAN, COMMIT, TFVARS, TICKET) == [P.PROV_MALFORMED]


def test_every_code_at_once_is_reported_in_a_fixed_order():
    other = copy.deepcopy(PLAN)
    other["x"] = 1
    codes = P.check_record(build(ticket_sys_id="ff" * 16), "ee" * 32, other, "9" * 40, b"x", TICKET)
    assert codes == [P.PROV_TICKET_MISMATCH, P.PROV_PLAN_MISMATCH, P.PROV_INTENT_MISMATCH, P.PROV_COMMIT_MISMATCH, P.PROV_TFVARS_MISMATCH]


def test_check_does_not_change_its_inputs():
    plan = copy.deepcopy(PLAN)
    r = build()
    check(r, plan_json=plan)
    assert plan == PLAN and r == build()


def test_the_functions_use_no_clock_file_or_network():
    import ast

    tree = ast.parse(Path(P.__file__).read_text(encoding="utf-8"))
    imported = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)} | {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"os", "socket", "httpx", "requests", "urllib", "sqlite3", "subprocess", "pathlib", "time"}
    assert "now(" not in Path(P.__file__).read_text(encoding="utf-8")
