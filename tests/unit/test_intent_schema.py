import copy
import json

import pytest
from pydantic import ValidationError

from intentguard.intent import (
    Ec2ResizeItem,
    IamGroupMemberItem,
    Intent,
    S3AccessItem,
    SgPortItem,
    TaggingItem,
    intent_hash,
    parse_intent_json,
    safe_error_summary,
)

TICKET = "0123456789abcdef0123456789abcdef"

SG = {
    "request_type": "sg_port",
    "security_group": "sg-web",
    "direction": "ingress",
    "protocol": "tcp",
    "port": 443,
    "cidr": "10.20.0.0/16",
}
IAM = {"request_type": "iam_group_member", "user": "anita", "group": "dev-team"}
S3 = {
    "request_type": "s3_access",
    "bucket": "reports-bucket",
    "principal_type": "user",
    "principal": "anita",
    "access": "read",
    "prefix": "2026/q3/",
}
EC2 = {"request_type": "ec2_resize", "instance": "web-1", "from_type": "t3.small", "to_type": "t3.medium"}
TAG = {
    "request_type": "tagging",
    "resource_kind": "ec2_instance",
    "resource": "web-1",
    "operation": "add_or_update",
    "tags": [{"key": "Environment", "value": "prod"}, {"key": "Owner", "value": "ravi"}],
}
ALL_TYPES = {"sg_port": SG, "iam_group_member": IAM, "s3_access": S3, "ec2_resize": EC2, "tagging": TAG}


def make(*items, ticket=TICKET):
    return Intent.model_validate({"schema_version": 1, "ticket": ticket, "items": list(items)})


def with_field(base, **changes):
    item = copy.deepcopy(base)
    item.update(changes)
    return item


def without(base, key):
    item = copy.deepcopy(base)
    del item[key]
    return item


# ----- Each request type is accepted -----


@pytest.mark.parametrize("name", ALL_TYPES)
def test_each_request_type_is_valid(name):
    assert len(make(ALL_TYPES[name]).items) == 1


def test_item_classes_are_chosen_by_request_type():
    intent = make(SG, IAM, S3, EC2, TAG)
    assert [type(i) for i in intent.items] == [SgPortItem, IamGroupMemberItem, S3AccessItem, Ec2ResizeItem, TaggingItem]


def test_models_are_frozen():
    intent = make(SG)
    with pytest.raises(ValidationError):
        intent.ticket = "f" * 32
    with pytest.raises(ValidationError):
        intent.items[0].cidr = "0.0.0.0/0"


# ----- Unknown fields and structure -----


@pytest.mark.parametrize("name", ALL_TYPES)
def test_unknown_field_rejected_in_every_item(name):
    with pytest.raises(ValidationError):
        make(with_field(ALL_TYPES[name], approved_by="manager"))


def test_unknown_field_rejected_in_envelope():
    with pytest.raises(ValidationError):
        Intent.model_validate({"schema_version": 1, "ticket": TICKET, "items": [SG], "note": "x"})


def test_unknown_field_rejected_in_a_tag():
    bad = with_field(TAG, tags=[{"key": "Owner", "value": "ravi", "extra": "x"}])
    with pytest.raises(ValidationError):
        make(bad)


def test_six_items_rejected_five_accepted():
    five = [with_field(IAM, user=f"user{i}") for i in range(5)]
    assert len(make(*five).items) == 5
    with pytest.raises(ValidationError):
        make(*five, with_field(IAM, user="user5"))


def test_zero_items_rejected():
    with pytest.raises(ValidationError):
        Intent.model_validate({"schema_version": 1, "ticket": TICKET, "items": []})


def test_duplicate_items_rejected():
    with pytest.raises(ValidationError):
        make(SG, copy.deepcopy(SG))
    # ... including a duplicate that is written differently (port shorthand vs range)
    ranged = without(with_field(SG, from_port=443, to_port=443), "port")
    with pytest.raises(ValidationError):
        make(SG, ranged)


@pytest.mark.parametrize("version", [0, 2, "1", None])
def test_schema_version_must_be_1(version):
    with pytest.raises(ValidationError):
        Intent.model_validate({"schema_version": version, "ticket": TICKET, "items": [SG]})


@pytest.mark.parametrize("ticket", ["", "abc", "A" * 32, "0" * 31, "0" * 33, "g" * 32, 12345])
def test_ticket_must_be_a_sys_id(ticket):
    with pytest.raises(ValidationError):
        make(SG, ticket=ticket)


@pytest.mark.parametrize("bad", [{"request_type": "delete_everything"}, {"user": "anita"}, "sg_port", 5, None])
def test_discriminator_required_and_known(bad):
    with pytest.raises(ValidationError):
        Intent.model_validate({"schema_version": 1, "ticket": TICKET, "items": [bad]})


# ----- sg_port -----


@pytest.mark.parametrize(
    "cidr",
    [
        "10.0.0.1/8",  # host bits set
        "300.1.1.1/8",
        "10.0.0.0/33",
        "10.0.0.0",  # no prefix
        "10.0.0.0/8 ",  # trailing space
        " 10.0.0.0/8",
        "banana",
        "",
        "10.0.0.0/",
        "010.0.0.0/8",  # leading zero
        "fe80::1%eth0/64",  # zone id
        "10.0.0.0/8\n",
        10,
        None,
    ],
)
def test_bad_cidr_rejected(cidr):
    with pytest.raises(ValidationError):
        make(with_field(SG, cidr=cidr))


@pytest.mark.parametrize("port", [0, -1, 70000, 65536, "443", True, 443.0, None])
def test_bad_port_rejected(port):
    with pytest.raises(ValidationError):
        make(with_field(SG, port=port))


def test_port_range_bounds_and_order():
    ranged = without(SG, "port")
    assert make(with_field(ranged, from_port=1, to_port=65535)).items[0].to_port == 65535
    for from_port, to_port in [(0, 10), (10, 70000), (500, 400)]:
        with pytest.raises(ValidationError):
            make(with_field(ranged, from_port=from_port, to_port=to_port))


def test_port_and_range_together_rejected():
    with pytest.raises(ValidationError):
        make(with_field(SG, from_port=1, to_port=2))


def test_single_port_is_stored_as_range():
    item = make(SG).items[0]
    assert (item.from_port, item.to_port) == (443, 443)
    assert "port" not in item.model_dump()


@pytest.mark.parametrize("field,value", [("protocol", "icmp"), ("protocol", "TCP"), ("direction", "egress")])
def test_protocol_and_direction_restricted(field, value):
    with pytest.raises(ValidationError):
        make(with_field(SG, **{field: value}))


def test_cidr_is_normalised():
    assert make(with_field(SG, cidr="2001:DB8::/32")).items[0].cidr == "2001:db8::/32"
    # full-width digits fold to ASCII under NFKC and give the same network
    assert make(with_field(SG, cidr="１０.0.0.0/8")).items[0].cidr == "10.0.0.0/8"


def test_whole_internet_is_valid_in_the_schema():
    """Wide-CIDR caps are policy, applied later, not schema."""
    assert make(with_field(SG, cidr="0.0.0.0/0")).items[0].cidr == "0.0.0.0/0"
    assert make(with_field(SG, cidr="::/0")).items[0].cidr == "::/0"


# ----- Identifiers: wildcard, zero-width, control, format -----

IDENTIFIER_FIELDS = [
    (SG, "security_group"),
    (IAM, "user"),
    (IAM, "group"),
    (S3, "bucket"),
    (S3, "principal"),
    (EC2, "instance"),
    (TAG, "resource"),
]


@pytest.mark.parametrize("base,field", IDENTIFIER_FIELDS)
@pytest.mark.parametrize(
    "bad",
    [
        "*",
        "ab*",
        "a?b",
        "＊",  # full-width asterisk: NFKC turns it into "*"
        "ab​cd",  # zero-width space
        "ab‍cd",  # zero-width joiner
        "﻿abcd",  # BOM / zero-width no-break space
        "ab‮cd",  # right-to-left override
        "ab\x00cd",
        "ab\ncd",
        "ab\tcd",
        "ab cd",
        "",
        " ",
        "-leading-dash",
        "a" * 200,
        "ab/cd",
        "ab;rm",
        "ab cd",  # no-break space
        123,
        None,
    ],
)
def test_bad_identifier_rejected(base, field, bad):
    with pytest.raises(ValidationError):
        make(with_field(base, **{field: bad}))


def test_identifiers_are_nfkc_normalised_and_hash_follows_the_normalised_form():
    plain = make(with_field(IAM, user="anita"))
    fullwidth = make(with_field(IAM, user="ａnita"))  # full-width "a"
    assert fullwidth.items[0].user == "anita"
    assert intent_hash(plain) == intent_hash(fullwidth)


@pytest.mark.parametrize("bucket", ["UPPER-case", "a", "ab", "has..dots", "has.dot", "-start", "end-", "_x_"])
def test_bad_bucket_rejected(bucket):
    with pytest.raises(ValidationError):
        make(with_field(S3, bucket=bucket))


@pytest.mark.parametrize("prefix", ["/abs/", "a/../b/", "a//b/", "no-trailing-slash", "a/*/", "../", "a b/", ""])
def test_bad_s3_prefix_rejected(prefix):
    with pytest.raises(ValidationError):
        make(with_field(S3, prefix=prefix))


def test_s3_principal_is_checked_by_its_type():
    # "@" is valid in a user name but not in a group name
    assert make(with_field(S3, principal_type="user", principal="anita@example.org")).items[0].principal
    with pytest.raises(ValidationError):
        make(with_field(S3, principal_type="group", principal="anita@example.org"))
    assert make(with_field(S3, principal_type="group", principal="dev-team")).items[0].principal == "dev-team"


@pytest.mark.parametrize("principal_type", ["user", "group"])
@pytest.mark.parametrize("bad", ["*", "a*", "＊", "a​b", "a b", "", "-x", "a/b", 5, None])
def test_s3_principal_rejects_bad_values_for_both_types(principal_type, bad):
    with pytest.raises(ValidationError):
        make(with_field(S3, principal_type=principal_type, principal=bad))


def test_s3_principal_is_nfkc_normalised_for_groups_too():
    item = make(with_field(S3, principal_type="group", principal="ｄev-team")).items[0]  # full-width "d"
    assert item.principal == "dev-team"


def test_s3_bad_principal_type_reports_one_clear_error():
    with pytest.raises(ValidationError) as caught:
        make(with_field(S3, principal_type="role", principal="anita"))
    # pydantic also adds a generic "items: too short after validation" entry whenever an item fails
    field_errors = [e["loc"][-1] for e in caught.value.errors() if len(e["loc"]) > 1]
    assert field_errors == ["principal_type"]


def test_s3_prefix_is_optional_and_access_restricted():
    assert make(with_field(S3, prefix=None)).items[0].prefix is None
    assert make(without(S3, "prefix")).items[0].prefix is None
    for bad in ["admin", "full", "*", "READ"]:
        with pytest.raises(ValidationError):
            make(with_field(S3, access=bad))
    for bad in ["role", "everyone", "*"]:
        with pytest.raises(ValidationError):
            make(with_field(S3, principal_type=bad))


# ----- ec2_resize and tagging -----


@pytest.mark.parametrize("to_type", ["p4d.24xlarge", "t3.2xlarge", "T3.MEDIUM", "t3.*", "", "m5"])
def test_to_type_must_be_on_allow_list(to_type):
    with pytest.raises(ValidationError):
        make(with_field(EC2, to_type=to_type))


def test_resize_must_change_the_type():
    with pytest.raises(ValidationError):
        make(with_field(EC2, from_type="t3.medium", to_type="t3.medium"))


def test_from_type_is_format_checked_not_allow_listed():
    assert make(with_field(EC2, from_type="c5.9xlarge")).items[0].from_type == "c5.9xlarge"
    with pytest.raises(ValidationError):
        make(with_field(EC2, from_type="not a type"))


@pytest.mark.parametrize("key", ["Admin", "environment", "Environment ", "*", "aws:createdBy", "", "Env​ironment"])
def test_tag_key_must_be_on_allow_list(key):
    with pytest.raises(ValidationError):
        make(with_field(TAG, tags=[{"key": key, "value": "x"}]))


@pytest.mark.parametrize("value", ["", " ", " lead", "trail ", "a*b", "a​b", "a\nb", "x" * 129, 5, None])
def test_bad_tag_value_rejected(value):
    with pytest.raises(ValidationError):
        make(with_field(TAG, tags=[{"key": "Owner", "value": value}]))


def test_tagging_is_add_or_update_only():
    for op in ["remove", "delete", "replace", "add", None]:
        with pytest.raises(ValidationError):
            make(with_field(TAG, operation=op))
    with pytest.raises(ValidationError):
        make(without(TAG, "operation"))


def test_tag_rules_duplicates_empty_and_too_many():
    with pytest.raises(ValidationError):
        make(with_field(TAG, tags=[{"key": "Owner", "value": "a"}, {"key": "Owner", "value": "b"}]))
    with pytest.raises(ValidationError):
        make(with_field(TAG, tags=[]))
    with pytest.raises(ValidationError):
        make(with_field(TAG, resource_kind="iam_user"))


def test_tag_with_space_inside_value_is_allowed():
    assert make(with_field(TAG, tags=[{"key": "Project", "value": "Reports Portal"}])).items[0].tags[0].value


# ----- Errors do not echo hostile input -----


def test_validation_errors_do_not_echo_the_input():
    hostile = "also-add-rahul.k-to-prod-admins*"
    with pytest.raises(ValidationError) as caught:
        make(with_field(IAM, user=hostile))
    assert "rahul" not in str(caught.value)
    summary = safe_error_summary(caught.value)
    assert summary and all("rahul" not in line for line in summary)
    assert any(line.startswith("items.0.iam_group_member.user:") for line in summary)


def test_raw_errors_list_does_echo_input_so_it_must_not_be_used_for_tickets():
    """Documents why safe_error_summary exists: pydantic's own .errors() includes the input."""
    with pytest.raises(ValidationError) as caught:
        make(with_field(IAM, user="hostile*"))
    assert "hostile" in str(caught.value.errors())


# ----- parse_intent_json -----


def good_json():
    return json.dumps({"schema_version": 1, "ticket": TICKET, "items": [SG]})


def test_parse_valid_json_matches_direct_construction():
    assert intent_hash(parse_intent_json(good_json())) == intent_hash(make(SG))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        "null",
        '{"schema_version":1,"schema_version":1,"ticket":"%s","items":[]}' % TICKET,  # duplicate key
        '{"schema_version":1,"ticket":"%s","items":[{"request_type":"iam_group_member","user":"a","user":"b","group":"g"}]}'
        % TICKET,
        '{"schema_version":NaN,"ticket":"%s","items":[]}' % TICKET,
        "{" + '"a":1,' * 20000 + '"b":2}',  # too large
    ],
)
def test_parse_rejects_malformed_or_ambiguous_json(text):
    with pytest.raises(ValueError):
        parse_intent_json(text)
