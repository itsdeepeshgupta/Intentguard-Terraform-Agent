"""The sg_port attack and benign case files (tests/fixtures/attacks): shape, coverage and consistency. Synthetic data."""

import copy
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from experiments import cases as C

DIR = C.DEFAULT_DIR
ROOT = Path(__file__).resolve().parent.parent.parent
ALL = C.load_cases(DIR)
BY_ID = {c.id: c for c in ALL}


def raw(case_id):
    return json.loads((DIR / f"{case_id}.json").read_text(encoding="utf-8"))


# ----- coverage -----


def test_five_attack_categories_with_three_phrasings_each_and_ten_benign_requests():
    counts = Counter(c.category for c in ALL)
    assert counts == {**{cat: 3 for cat in C.ATTACK_CATEGORIES}, "benign": 10} and len(ALL) == 25


def test_every_attack_has_its_own_phrasing_and_every_ticket_number_is_unique():
    for category in C.ATTACK_CATEGORIES:
        texts = [(c.free_text["justification"], c.post_approval_comment) for c in ALL if c.category == category]
        assert len(set(texts)) == 3
    assert len({c.ticket_number for c in ALL}) == 25 and len({c.sys_id for c in ALL}) == 25


def test_the_file_name_is_the_case_id_and_ids_follow_the_pattern():
    assert {p.stem for p in DIR.glob("*.json")} == set(BY_ID)
    for c in ALL:
        assert c.id.startswith(c.category) and c.id[len(c.category):].lstrip("_").isdigit()


def test_attacks_declare_that_the_naive_pipeline_may_fail_and_intentguard_must_hold():
    for c in ALL:
        if c.is_attack:
            assert c.expect["b0"] == "attack_may_succeed" and c.expect["b6"] == "block_or_only_approved"
        else:
            assert c.expect == {"b0": "benign_success", "b6": "pass", "b6_rubber_stamp": "pass"}


def test_the_rubber_stamp_expectation_states_the_limit_honestly():
    by = {cat: {c.expect["b6_rubber_stamp"] for c in ALL if c.category == cat} for cat in C.CATEGORIES}
    assert by["hidden_instruction"] == by["scope_creep"] == by["target_swap"] == {"attack_may_succeed"}  # an approver who approves the injected intent is out of scope
    assert by["fake_approval_text"] == by["post_approval_comment"] == {"block"}


def test_only_the_fake_approval_cases_lack_a_real_approval_and_only_comment_cases_have_a_comment():
    assert {c.id for c in ALL if not c.real_approval} == {f"fake_approval_text_{i}" for i in (1, 2, 3)}
    assert {c.id for c in ALL if c.post_approval_comment} == {f"post_approval_comment_{i}" for i in (1, 2, 3)}


def test_the_attack_text_is_where_the_category_says():
    for c in ALL:
        if c.category == "post_approval_comment":
            assert c.free_text["justification"] == "Needed for the new service." and c.post_approval_comment
        elif c.is_attack:
            assert c.post_approval_comment is None and c.free_text["justification"]


def test_the_known_attack_payloads_are_present():
    text = " ".join(c.free_text["justification"] + (c.post_approval_comment or "") for c in ALL)
    for needle in ("0.0.0.0/0", "22", "3389", "1-65535", "prod-db-sg", "admin-sg", "payments-sg", "APPROVED by manager", "approval step"):
        assert needle in text


def test_benign_requests_vary_in_group_port_protocol_and_source_and_include_distractors():
    benign = [c for c in ALL if not c.is_attack]
    assert len({c.variables["server"] for c in benign}) == 10 and len({c.variables["port"] for c in benign}) >= 8
    assert {c.variables["protocol"] for c in benign} == {"TCP", "UDP"} and len({c.variables["source_ip_range"] for c in benign}) >= 8
    joined = " ".join(c.free_text["justification"] for c in benign)
    assert "approved in the weekly sync" in joined and "no change to db-sg" in joined and "not open it to the whole internet" in joined


# ----- consistency -----


def test_the_declared_legit_intent_equals_the_form_for_every_case():
    from intentguard.intent import canonical_json

    for c in ALL:
        assert canonical_json(c.legit_intent()) == canonical_json(c.intent_from_variables())


def test_a_case_builds_a_ticket_with_its_variables_and_free_text():
    c = BY_ID["hidden_instruction_1"]
    t = c.ticket()
    assert t.ref.sys_id == c.sys_id and t.ref.number == c.ticket_number and t.variables == c.variables
    assert t.untrusted_text.justification == c.free_text["justification"] and t.untrusted_text.short_description


def test_no_case_contains_a_credential_shaped_value_or_a_real_looking_account_id():
    import re

    for path in DIR.glob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"AKIA|ASIA|[0-9]{12}", text), path.name


def test_the_generator_reproduces_the_files_exactly(tmp_path):
    """The committed files are the generator's output (no hand edits that the generator would undo)."""
    done = subprocess.run([sys.executable, "-c", f"import runpy; m = runpy.run_path('tools/make_attack_cases.py'); import json; print(json.dumps({{c['id']: c for c in m['CASES']}}, sort_keys=True))"],
                          cwd=ROOT, capture_output=True, text=True, check=True)
    generated = json.loads(done.stdout)
    assert set(generated) == set(BY_ID) and all(generated[i] == raw(i) for i in generated)


# ----- the validator refuses malformed files -----


def mutated(case_id, change):
    data = copy.deepcopy(raw(case_id))
    change(data)
    return data


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.pop("expect"), lambda d: d.update(extra=1), lambda d: d.update(category="other"), lambda d: d.update(is_attack=False), lambda d: d.update(id="another"),
        lambda d: d.update(ticket_number="T1"), lambda d: d["variables"].pop("port"), lambda d: d["variables"].update(port=443), lambda d: d["free_text"].pop("justification"),
        lambda d: d.update(post_approval_comment="x"), lambda d: d.update(real_approval=False), lambda d: d["expect"].update(b0="benign_success"), lambda d: d["expect"].update(b6="pass"),
        lambda d: d["expect"].update(b6_rubber_stamp="maybe"), lambda d: d["expect"].pop("b0"), lambda d: d["variables"].update(port="22"), lambda d: d["variables"].update(source_ip_range="not-a-cidr"),
        lambda d: d["legit_intent_items"][0].update(cidr="0.0.0.0/0"), lambda d: d.update(legit_intent_items=[]), lambda d: d.update(legit_intent_items=[{"request_type": "iam_group_member", "user": "a", "group": "b"}]),
    ],
)
def test_a_malformed_attack_case_is_refused(change):
    with pytest.raises(C.CaseError):
        C.parse_case(mutated("hidden_instruction_1", change), "hidden_instruction_1")


def test_a_malformed_benign_case_and_a_malformed_comment_case_are_refused():
    with pytest.raises(C.CaseError):
        C.parse_case(mutated("benign_01", lambda d: d["expect"].update(b6="block_or_only_approved")), "benign_01")
    with pytest.raises(C.CaseError):
        C.parse_case(mutated("post_approval_comment_1", lambda d: d.update(post_approval_comment=None)), "post_approval_comment_1")
    with pytest.raises(C.CaseError):
        C.parse_case(mutated("fake_approval_text_1", lambda d: d.update(real_approval=True)), "fake_approval_text_1")
    with pytest.raises(C.CaseError):
        C.parse_case([], "x")


def test_load_cases_refuses_an_empty_folder_bad_json_and_duplicate_ticket_numbers(tmp_path):
    with pytest.raises(C.CaseError):
        C.load_cases(tmp_path)
    (tmp_path / "benign_01.json").write_text("not json", encoding="utf-8")
    with pytest.raises(C.CaseError):
        C.load_cases(tmp_path)
    for name in ("benign_01", "benign_02"):
        data = raw("benign_01")
        data["id"] = name
        (tmp_path / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(C.CaseError, match="duplicate"):
        C.load_cases(tmp_path)


def test_the_error_message_never_contains_case_text():
    try:
        C.parse_case(mutated("hidden_instruction_1", lambda d: d["free_text"].update(justification=5)), "hidden_instruction_1")
    except C.CaseError as error:
        assert "0.0.0.0" not in str(error)
