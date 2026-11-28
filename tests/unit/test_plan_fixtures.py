"""The plan fixtures under tests/fixtures/plans: complete, labelled, and free of account ids and keys."""

import json
import re
from pathlib import Path

import pytest

DIR = Path(__file__).resolve().parent.parent / "fixtures" / "plans"
MANIFEST = json.loads((DIR / "MANIFEST.json").read_text(encoding="utf-8"))
NAMES = sorted(n for n in MANIFEST if not n.startswith("_"))
REQUIRED = {"benign", "missing", "wrong_port", "wrong_cidr", "extra_rule", "extra_resource", "destroy_instead"}


def test_every_required_fixture_is_listed_and_every_listed_fixture_exists():
    assert REQUIRED <= set(NAMES)
    assert sorted(p.stem for p in DIR.glob("*.json") if p.name != "MANIFEST.json") == NAMES


@pytest.mark.parametrize("name", NAMES)
def test_each_fixture_is_labelled_real_or_hand_edited(name):
    origin = MANIFEST[name]["origin"]
    assert origin.startswith(("real LocalStack output", "hand-edited")), origin


@pytest.mark.parametrize("name", NAMES)
def test_each_fixture_is_a_plan_without_account_ids_or_keys(name):
    text = (DIR / f"{name}.json").read_text(encoding="utf-8")
    plan = json.loads(text)
    assert plan["format_version"].startswith("1.")
    assert not re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", text), "a 12-digit account id is left in the fixture"
    assert not re.search(r"AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|aws_secret|SecretAccessKey", text)
    assert "000000000000" not in text


def test_real_fixtures_came_from_localstack_and_say_so():
    real = [n for n in NAMES if MANIFEST[n]["origin"].startswith("real")]
    assert {"benign", "missing", "wrong_port", "wrong_cidr", "extra_rule", "destroy_instead"} <= set(real)
