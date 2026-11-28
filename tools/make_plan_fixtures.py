"""Generate the real-LocalStack plan fixtures under tests/fixtures/plans/ (run from the intentguard/ folder).

    .venv/bin/python tools/make_plan_fixtures.py

Needs: LocalStack on 127.0.0.1:4566 and terraform on PATH. Works in a throw-away copy of infra/sg_port, applies only
to LocalStack (intentguard.terraform_runner refuses anything else), and strips account ids from the saved JSON.
The two hand-edited fixtures (extra_resource and the "unknown action" cases used by the tests) are NOT made here.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from intentguard import terraform_runner as tr
from intentguard.target import load_target_settings

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "infra" / "sg_port"
OUT = ROOT / "tests" / "fixtures" / "plans"

APPROVED = {"protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr": "10.20.0.0/16"}
BASE_VARS = {"sg_name": "web-sg", "create_test_vpc": True}

# name -> rules (state before the plan is the baseline unless the name is in NEEDS_APPLIED_RULE)
SCENARIOS = {
    "benign": {"r1": APPROVED},
    "wrong_port": {"r1": {**APPROVED, "from_port": 22, "to_port": 22}},
    "wrong_cidr": {"r1": {**APPROVED, "cidr": "0.0.0.0/0"}},
    "extra_rule": {"r1": APPROVED, "r2": {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}},
    "missing": {},
}
NEEDS_APPLIED_RULE = {
    "destroy_instead": {},
    "update_instead": {"r1": {**APPROVED, "cidr": "10.30.0.0/16"}},
}


def redact(text: str) -> str:
    return re.sub(r"(?<![0-9])[0-9]{12}(?![0-9])", "REDACTED_ACCOUNT", text)


def main() -> int:
    settings = load_target_settings(None)
    if settings.target != "localstack":
        print("TARGET must be localstack")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="ig_sgport_"))
    try:
        shutil.copy(SRC / "main.tf", work / "main.tf")
        lock = SRC / ".terraform.lock.hcl"
        if lock.is_file():
            shutil.copy(lock, work / lock.name)
        tr.init(settings, work)
        if not lock.is_file() and (work / ".terraform.lock.hcl").is_file():
            shutil.copy(work / ".terraform.lock.hcl", lock)

        def make(name: str, rules: dict, apply_it: bool = False) -> None:
            (work / "vars.tfvars.json").write_text(json.dumps({**BASE_VARS, "ingress_rules": rules}), encoding="utf-8")
            tr.plan(settings, work, "plan.bin", "vars.tfvars.json")
            data = tr.show_json(settings, work, "plan.bin")
            if name:
                (OUT / f"{name}.json").write_text(redact(json.dumps(data, indent=2, sort_keys=True)) + "\n", encoding="utf-8")
                changes = [(c["address"], c["change"]["actions"]) for c in data.get("resource_changes", [])]
                print(name, [c for c in changes if c[1] not in (["no-op"], ["read"])])
            if apply_it:
                tr.apply(settings, work, "plan.bin")

        make("", {}, apply_it=True)  # baseline: the VPC and the security group, no rules
        for name, rules in SCENARIOS.items():
            make(name, rules)
        make("", {"r1": APPROVED}, apply_it=True)  # the approved rule now exists in the state
        for name, rules in NEEDS_APPLIED_RULE.items():
            make(name, rules)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
