"""Make the HAND-EDITED plan fixtures from the real benign.json (run from the intentguard/ folder).

    .venv/bin/python tools/make_hand_edited_fixtures.py

These are not terraform output: they are benign.json with one deliberate edit each, written to show shapes that the
real LocalStack runs did not produce (this provider updates a rule's CIDR in place, and no extra resource was planned).
"""

import copy
import json
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "plans"
benign = json.loads((DIR / "benign.json").read_text(encoding="utf-8"))


def rule(plan):
    return next(c for c in plan["resource_changes"] if c["type"] == "aws_vpc_security_group_ingress_rule")


# An unrelated resource is created in the same plan.
extra = copy.deepcopy(benign)
extra["resource_changes"].append(
    {
        "address": "aws_s3_bucket.unrelated",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "unrelated",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": {"bucket": "unrelated-bucket", "force_destroy": False},
            "after_unknown": {"id": True, "arn": True},
            "before_sensitive": False,
            "after_sensitive": {},
        },
    }
)

# The approved rule is replaced (delete then create) instead of created.
replace = copy.deepcopy(benign)
change = rule(replace)["change"]
change["actions"] = ["delete", "create"]
change["before"] = {**change["after"], "id": "sgr-0123456789abcdef0", "arn": "arn:aws:ec2:us-east-1:REDACTED_ACCOUNT:security-group-rule/sgr-0123456789abcdef0", "security_group_rule_id": "sgr-0123456789abcdef0"}
change["replace_paths"] = [["cidr_ipv4"]]

for name, plan in (("extra_resource", extra), ("replace_instead", replace)):
    (DIR / f"{name}.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", name)
