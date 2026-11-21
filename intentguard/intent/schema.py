"""The structured intent: what an approver approves, and the trust root of IntentGuard.

Everything here is strict (no coercion), frozen and closed (unknown fields are rejected). Validation errors
never echo the input. Policy limits (for example a cap on how wide a CIDR may be) are NOT part of the schema:
0.0.0.0/0 is a valid value here and is judged later by policy.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from intentguard.intent.allowlists import ALLOWED_INSTANCE_TYPES, ALLOWED_TAG_KEYS
from intentguard.intent.canonical import canonical_item
from intentguard.intent.identifiers import identifier, sanitise

SCHEMA_VERSION = 1
MAX_ITEMS = 5
MAX_INTENT_JSON_BYTES = 64 * 1024

Port = Annotated[int, Field(strict=True, ge=1, le=65535)]

# One alias per identifier kind (see identifiers.PATTERNS).
SecurityGroupName = identifier("security_group")
UserName = identifier("user")
GroupName = identifier("group")
BucketName = identifier("bucket")
S3Prefix = identifier("s3_prefix")
InstanceName = identifier("instance")
InstanceType = identifier("instance_type")
ResourceName = identifier("resource")
TagKey = identifier("tag_key")
TagValue = identifier("tag_value")
SysId = identifier("sys_id")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


# ----- The five request types -----


class SgPortItem(_Model):
    """Open one port (or range) on one security group, ingress only."""

    request_type: Literal["sg_port"]
    security_group: SecurityGroupName
    direction: Literal["ingress"]
    protocol: Literal["tcp", "udp"]
    from_port: Port
    to_port: Port
    cidr: str = Field(strict=True)

    @model_validator(mode="before")
    @classmethod
    def single_port_shorthand(cls, data):
        """`port` is accepted as shorthand and stored as from_port == to_port, so one meaning has one form."""
        if isinstance(data, dict) and "port" in data:
            if "from_port" in data or "to_port" in data:
                raise ValueError("give either port or from_port/to_port, not both")
            data = {**data, "from_port": data["port"], "to_port": data["port"]}
            del data["port"]
        return data

    @model_validator(mode="after")
    def port_order(self):
        if self.from_port > self.to_port:
            raise ValueError("from_port must not be greater than to_port")
        return self

    @field_validator("cidr")
    @classmethod
    def normalised_cidr(cls, value: str) -> str:
        text = sanitise(value, "cidr")  # NFKC, control characters, wildcards, character set
        try:
            network = ipaddress.ip_network(text, strict=True)  # host bits set -> error
        except ValueError:
            raise ValueError("cidr: not a valid network address (host bits must be zero)") from None
        return str(network)


class IamGroupMemberItem(_Model):
    """Add one user to one IAM group."""

    request_type: Literal["iam_group_member"]
    user: UserName
    group: GroupName


class S3AccessItem(_Model):
    """Give one principal one access level on one bucket, optionally limited to a prefix."""

    request_type: Literal["s3_access"]
    bucket: BucketName
    principal_type: Literal["user", "group"]
    principal: str = Field(strict=True)  # checked against the user or group pattern, see below
    access: Literal["read", "write", "read_write"]
    prefix: S3Prefix | None = None

    @field_validator("principal")
    @classmethod
    def principal_matches_its_type(cls, value: str, info: ValidationInfo) -> str:
        kind = info.data.get("principal_type")
        if kind not in ("user", "group"):
            return value  # principal_type already failed; that error is reported
        return sanitise(value, kind)  # a group name never gets the wider user pattern (e.g. "@")


class Ec2ResizeItem(_Model):
    """Change one instance to an allow-listed type."""

    request_type: Literal["ec2_resize"]
    instance: InstanceName
    from_type: InstanceType
    to_type: InstanceType

    @field_validator("to_type")
    @classmethod
    def to_type_allowed(cls, value: str) -> str:
        if value not in ALLOWED_INSTANCE_TYPES:
            raise ValueError("to_type: instance type is not on the allow-list")
        return value

    @model_validator(mode="after")
    def must_change(self):
        if self.from_type == self.to_type:
            raise ValueError("from_type and to_type must differ")
        return self


class Tag(_Model):
    key: TagKey
    value: TagValue

    @field_validator("key")
    @classmethod
    def key_allowed(cls, value: str) -> str:
        if value not in ALLOWED_TAG_KEYS:
            raise ValueError("key: tag key is not on the allow-list")
        return value


class TaggingItem(_Model):
    """Add or update tags on one resource. Removing a tag cannot be expressed."""

    request_type: Literal["tagging"]
    resource_kind: Literal["ec2_instance", "s3_bucket", "security_group"]
    resource: ResourceName
    operation: Literal["add_or_update"]
    tags: tuple[Tag, ...] = Field(min_length=1, max_length=10)

    @field_validator("tags")
    @classmethod
    def unique_sorted_keys(cls, tags: tuple[Tag, ...]) -> tuple[Tag, ...]:
        keys = [t.key for t in tags]
        if len(set(keys)) != len(keys):
            raise ValueError("tags: duplicate keys")
        return tuple(sorted(tags, key=lambda t: t.key))  # one order, so one meaning has one form


IntentItem = Annotated[
    Union[SgPortItem, IamGroupMemberItem, S3AccessItem, Ec2ResizeItem, TaggingItem],
    Field(discriminator="request_type"),
]


# ----- Envelope -----


class Intent(_Model):
    schema_version: Literal[1]
    ticket: SysId  # the RITM sys_id (32 lowercase hex characters)
    items: tuple[IntentItem, ...] = Field(min_length=1, max_length=MAX_ITEMS)

    @model_validator(mode="after")
    def no_duplicate_items(self):
        rendered = [canonical_item(item) for item in self.items]
        if len(set(rendered)) != len(rendered):
            raise ValueError("items: the same item appears more than once")
        return self


# ----- Errors -----


def safe_error_summary(error: ValidationError) -> list[str]:
    """One line per problem, as "location: message", with no input values.

    Use this (not ValidationError.errors(), which includes the input and context) for anything written to a
    ticket, a work note or a log. Messages come from the schema's own rules and pydantic's fixed texts.
    """
    lines = []
    for problem in error.errors(include_input=False, include_context=False, include_url=False):
        location = ".".join(str(part) for part in problem["loc"]) or "intent"
        lines.append(f"{location}: {problem['msg']}")
    return lines


# ----- Parsing -----


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key in JSON object")
    return dict(pairs)


def _reject_constant(name):
    raise ValueError("NaN and Infinity are not allowed")


def parse_intent_json(text: str) -> Intent:
    """Parse an intent from JSON text (for example the LLM's proposal).

    Stricter than plain model_validate_json: size-capped, and duplicate keys or NaN/Infinity are rejected
    instead of being resolved silently. Raises ValueError (or pydantic.ValidationError, a ValueError).
    """
    if len(text.encode("utf-8")) > MAX_INTENT_JSON_BYTES:
        raise ValueError("intent JSON is too large")
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except json.JSONDecodeError:
        raise ValueError("intent is not valid JSON") from None
    return Intent.model_validate(data)
