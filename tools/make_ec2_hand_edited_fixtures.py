"""Make the HAND-EDITED EC2 plan fixtures from the real LocalStack ones (run from the intentguard/ folder).

    .venv/bin/python tools/make_ec2_hand_edited_fixtures.py

Reads tests/fixtures/plans/ec2/ec2_*.json (real LocalStack output, made by tools/make_ec2_plan_fixtures.py) and writes
- `*_clean.json`: the real file with ONE LocalStack artifact removed. LocalStack reads an instance's vpc_security_group_ids back
  empty, so every real update plan also shows that attribute changing; real AWS is expected not to. A clean file is therefore
  "the shape we expect from real AWS", NOT something observed there. An instance entry left with no difference becomes no-op.
- `attack_*.json`: one deliberate edit each of a clean file (a wrong value, an extra change, a world-open rule ...).
Everything written here is hand-edited and is labelled so in tests/fixtures/plans/ec2/MANIFEST.json.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "plans" / "ec2"
MANIFEST = DIR / "MANIFEST.json"


def load(name: str) -> dict:
    return json.loads((DIR / f"{name}.json").read_text(encoding="utf-8"))


def entry(plan: dict, kind: str) -> dict:
    return next(c for c in plan["resource_changes"] if c["type"] == kind)


def clean(plan: dict) -> dict:
    """Remove the LocalStack read-back artifact; an instance with no remaining difference becomes no-op."""
    plan = copy.deepcopy(plan)
    for c in plan["resource_changes"]:
        if c["type"] == "aws_instance" and c["change"]["actions"] == ["update"]:
            change = c["change"]
            change["before"]["vpc_security_group_ids"] = copy.deepcopy(change["after"]["vpc_security_group_ids"])
            if change["before"] == change["after"]:
                change["actions"] = ["no-op"]
    return plan


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.is_file() else {}
    for key in [k for k in manifest if k.startswith("attack_") or k.endswith("_clean")]:
        del manifest[key]
    out: dict[str, tuple[dict, str]] = {}
    real_to_clean = ["ec2_rule_add", "ec2_rule_and_resize", "ec2_resize", "ec2_tagging", "ec2_resize_and_tag", "ec2_two_rules", "ec2_rule_removed"]
    for name in real_to_clean:
        out[f"{name}_clean"] = (clean(load(name)), f"hand-edited ({name}.json with the LocalStack vpc_security_group_ids read-back artifact removed; the shape expected from real AWS, not observed there)")

    def attack(name: str, base: str, edit, note: str) -> None:
        plan = copy.deepcopy(out[base][0])
        edit(plan)
        out[f"attack_{name}"] = (plan, f"hand-edited ({base}.json + {note})")

    def set_after(kind: str, **values):
        def run(plan):
            entry(plan, kind)["change"]["after"].update(values)
        return run

    def inst(plan):
        return entry(plan, "aws_instance")["change"]

    attack("resize_wrong_type", "ec2_resize_clean", set_after("aws_instance", instance_type="t3.medium"), "the new type is t3.medium")
    attack("resize_other_instance", "ec2_resize_clean", lambda p: [inst(p)[k].__setitem__("tags", {**inst(p)[k]["tags"], "Name": "other-app"}) for k in ("before", "after")], "the instance is named other-app")
    attack("resize_extra_attribute", "ec2_resize_clean", set_after("aws_instance", user_data="changed"), "user_data changes too")
    attack("resize_extra_tag", "ec2_resize_clean", lambda p: inst(p)["after"].__setitem__("tags", {**inst(p)["after"]["tags"], "Owner": "team-a"}), "a tag is added too")
    attack("resize_type_unknown", "ec2_resize_clean", lambda p: inst(p)["after_unknown"].__setitem__("instance_type", True), "instance_type is known only after apply")
    attack("resize_unknown_other", "ec2_resize_clean", lambda p: inst(p)["after_unknown"].__setitem__("public_ip", True), "public_ip is known only after apply")
    attack("resize_from_wrong", "ec2_resize_clean", lambda p: inst(p)["before"].__setitem__("instance_type", "t3.nano"), "the instance was not t3.micro before")
    attack("tagging_removed", "ec2_tagging_clean", lambda p: inst(p)["after"]["tags"].pop("Environment"), "the Environment tag is removed")
    attack("tagging_extra_tag", "ec2_tagging_clean", lambda p: inst(p)["after"]["tags"].__setitem__("CostCenter", "x1"), "an extra tag CostCenter is added")
    attack("tagging_wrong_value", "ec2_tagging_clean", lambda p: inst(p)["after"]["tags"].__setitem__("Owner", "team-b"), "Owner has another value")
    attack("tagging_name_changed", "ec2_tagging_clean", lambda p: inst(p)["after"]["tags"].__setitem__("Name", "renamed"), "the Name tag changes")
    attack("tagging_with_resize", "ec2_tagging_clean", set_after("aws_instance", instance_type="t3.small"), "instance_type changes too")

    def second_resource_tagged(plan):
        sg = entry(plan, "aws_security_group")
        sg["change"]["actions"] = ["update"]
        sg["change"]["before"]["tags"] = {}
        sg["change"]["after"]["tags"] = {"Owner": "team-a"}

    attack("tagging_second_resource", "ec2_tagging_clean", second_resource_tagged, "the security group is tagged too")
    attack("rule_world", "ec2_rule_add_clean", set_after("aws_vpc_security_group_ingress_rule", cidr_ipv4="0.0.0.0/0"), "the rule is open to 0.0.0.0/0")
    attack("rule_world_ipv6", "ec2_rule_add_clean", set_after("aws_vpc_security_group_ingress_rule", cidr_ipv4=None, cidr_ipv6="::/0"), "the rule is open to ::/0")
    attack("rule_wrong_port", "ec2_rule_add_clean", set_after("aws_vpc_security_group_ingress_rule", from_port=22, to_port=22), "the port is 22")

    def instance_created(plan):
        inst(plan)["actions"] = ["create"]
        inst(plan)["before"] = None

    attack("rule_with_instance_create", "ec2_rule_add_clean", instance_created, "the instance is created")
    attack("rule_with_instance_destroy", "ec2_rule_add_clean", lambda p: inst(p).__setitem__("actions", ["delete"]), "the instance is deleted")
    attack("resize_with_replace", "ec2_resize_clean", lambda p: inst(p).__setitem__("actions", ["delete", "create"]), "the instance is replaced")
    attack("resize_big", "ec2_resize_clean", set_after("aws_instance", instance_type="t3.2xlarge"), "the new type is t3.2xlarge")
    for name, (plan, origin) in out.items():
        (DIR / f"{name}.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest[name] = {"origin": origin}
    for p in sorted(DIR.glob("ec2_*.json")):
        manifest.setdefault(p.stem, {"origin": "real LocalStack output (LocalStack 4.14.0, terraform 1.17.2, AWS provider 5.100.0; it reads vpc_security_group_ids back empty, so update plans also show that attribute)"})
    manifest = {"_note": "Intent used by tests/unit/test_ec2_matchers.py. 'origin' says how each file was made. Real files: tools/make_ec2_plan_fixtures.py against LocalStack; account ids are replaced by REDACTED_ACCOUNT. Hand-edited files: tools/make_ec2_hand_edited_fixtures.py. Nothing here came from real AWS.", **dict(sorted((k, v) for k, v in manifest.items() if not k.startswith("_")))}
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} hand-edited fixtures and the manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
