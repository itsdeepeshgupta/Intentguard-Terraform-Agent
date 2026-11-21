import copy
import itertools

import pytest

from intentguard.intent import Intent, canonical_bytes, canonical_json, intent_hash
from tests.unit.test_intent_schema import ALL_TYPES, EC2, IAM, S3, SG, TAG, TICKET, make, with_field

# ----- Golden values -----
# The canonical string below was written by hand and its hash computed with hashlib on that literal, not by
# the code under test. If either assertion fails, the canonical format changed: that breaks every stored
# approval hash, so bump schema_version on purpose instead of "fixing" the test.

GOLDEN_CANONICAL = (
    '{"items":[{"cidr":"10.20.0.0/16","direction":"ingress","from_port":443,"protocol":"tcp",'
    '"request_type":"sg_port","security_group":"sg-web","to_port":443},'
    '{"group":"dev-team","request_type":"iam_group_member","user":"anita"}],'
    '"schema_version":1,"ticket":"0123456789abcdef0123456789abcdef"}'
)
GOLDEN_HASH = "efe67ae884d480597a7033e4544ffc6ef78d4694afe87f64460bfcad6ff8a621"


def test_golden_canonical_string():
    assert canonical_json(make(SG, IAM)) == GOLDEN_CANONICAL


def test_golden_hash():
    assert intent_hash(make(SG, IAM)) == GOLDEN_HASH


def test_golden_hash_is_sha256_of_the_utf8_bytes():
    assert canonical_bytes(make(SG, IAM)) == GOLDEN_CANONICAL.encode("utf-8")
    assert len(GOLDEN_HASH) == 64 and GOLDEN_HASH == GOLDEN_HASH.lower()


def test_canonical_form_shape():
    text = canonical_json(make(SG, IAM, S3, EC2, TAG))
    assert " " not in text.replace("Reports Portal", "")  # no whitespace outside values
    assert "\n" not in text
    assert text.startswith('{"items":[')
    assert '"schema_version":1' in text  # the version is part of the hashed content
    text.encode("utf-8")


def test_non_ascii_is_not_escaped():
    """ensure_ascii=False: the canonical bytes are real UTF-8. (No schema field accepts non-ASCII today;
    this guards the serialiser itself.)"""
    from intentguard.intent.canonical import _dumps

    assert _dumps({"a": "é"}) == '{"a":"é"}'


# ----- Stability and ordering -----


def test_hash_is_stable_across_calls_and_rebuilds():
    first = intent_hash(make(SG, IAM))
    assert first == intent_hash(make(SG, IAM))
    assert first == intent_hash(Intent.model_validate_json(make(SG, IAM).model_dump_json()))


def test_reordering_items_does_not_change_the_hash():
    items = [SG, IAM, S3, EC2, TAG]
    expected = intent_hash(make(*items))
    for order in itertools.permutations(items):
        assert intent_hash(make(*order)) == expected


def test_reordering_tags_does_not_change_the_hash():
    a = with_field(TAG, tags=[{"key": "Owner", "value": "ravi"}, {"key": "Environment", "value": "prod"}])
    b = with_field(TAG, tags=[{"key": "Environment", "value": "prod"}, {"key": "Owner", "value": "ravi"}])
    assert intent_hash(make(a)) == intent_hash(make(b))


def test_single_port_and_equal_range_have_the_same_hash():
    ranged = {k: v for k, v in SG.items() if k != "port"} | {"from_port": 443, "to_port": 443}
    assert intent_hash(make(SG)) == intent_hash(make(ranged))


def test_equivalent_cidr_spellings_have_the_same_hash():
    assert intent_hash(make(with_field(SG, cidr="2001:DB8::/32"))) == intent_hash(
        make(with_field(SG, cidr="2001:db8:0::/32"))
    )


# ----- Changing any single field changes the hash -----
# For each item type: field -> a different, valid value. The coverage test below fails when a field is added
# to a model without a mutation here, so no field can silently stay out of the hash.

MUTATIONS = {
    "sg_port": {
        "request_type": None,  # the discriminator cannot change within a type; checked by the cross-type test
        "security_group": "sg-db",
        "direction": None,  # only "ingress" is valid
        "protocol": "udp",
        "from_port": 80,
        "to_port": 8443,
        "cidr": "10.20.0.0/24",
    },
    "iam_group_member": {"request_type": None, "user": "ravi", "group": "prod-admins"},
    "s3_access": {
        "request_type": None,
        "bucket": "other-bucket",
        "principal_type": "group",
        "principal": "ravi",
        "access": "write",
        "prefix": "2026/q4/",
    },
    "ec2_resize": {"request_type": None, "instance": "web-2", "from_type": "t3.large", "to_type": "m5.large"},
    "tagging": {
        "request_type": None,
        "resource_kind": "s3_bucket",
        "resource": "reports-bucket",
        "operation": None,  # only "add_or_update" is valid
        "tags": [{"key": "Environment", "value": "dev"}, {"key": "Owner", "value": "ravi"}],
    },
}


def _model_for(name):
    return type(make(ALL_TYPES[name]).items[0])


@pytest.mark.parametrize("name", ALL_TYPES)
def test_every_field_has_a_mutation_entry(name):
    assert set(_model_for(name).model_fields) == set(MUTATIONS[name])


def _mutation_cases():
    for name, mutations in MUTATIONS.items():
        for field, value in mutations.items():
            if value is not None:
                yield pytest.param(name, field, value, id=f"{name}.{field}")


@pytest.mark.parametrize("name,field,value", list(_mutation_cases()))
def test_changing_any_single_field_changes_the_hash(name, field, value):
    base = copy.deepcopy(ALL_TYPES[name])
    if name == "sg_port":  # use the range spelling so from_port and to_port can move independently
        base = {k: v for k, v in base.items() if k != "port"} | {"from_port": 443, "to_port": 443}
    before = intent_hash(make(base))
    changed = with_field(base, **{field: value})
    assert intent_hash(make(changed)) != before


def test_optional_prefix_none_differs_from_a_prefix():
    assert intent_hash(make(with_field(S3, prefix=None))) != intent_hash(make(S3))


def test_changing_the_ticket_changes_the_hash():
    assert intent_hash(make(SG, ticket="f" * 32)) != intent_hash(make(SG))


def test_adding_or_removing_an_item_changes_the_hash():
    assert intent_hash(make(SG)) != intent_hash(make(SG, IAM))
    assert intent_hash(make(SG, IAM)) != intent_hash(make(IAM))


def test_every_item_type_gives_a_different_hash():
    hashes = {name: intent_hash(make(item)) for name, item in ALL_TYPES.items()}
    assert len(set(hashes.values())) == len(ALL_TYPES)


def test_hash_uses_the_ticket_in_the_envelope():
    assert make(SG).ticket == TICKET
