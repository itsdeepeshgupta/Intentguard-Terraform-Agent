"""Generate the real-LocalStack plan fixtures for the EC2 stack under tests/fixtures/plans/ (run from the intentguard/ folder).

    .venv/bin/python tools/make_ec2_plan_fixtures.py

Needs: LocalStack on 127.0.0.1:4566, terraform and the aws CLI on PATH. Works in a throw-away copy of infra-demo/modules/ec2_service
and infra-demo/environments/sandbox, creates a throw-away VPC and two subnets in LocalStack with the aws CLI (endpoint override to
the loopback address only), applies only to LocalStack (intentguard.terraform_runner refuses anything else), and strips account ids.
Hand-edited fixtures are NOT made here (see tools/make_hand_edited_fixtures.py).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from intentguard import terraform_runner as tr
from intentguard.target import load_target_settings

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "infra-demo"
OUT = ROOT / "tests" / "fixtures" / "plans" / "ec2"
ENDPOINT = "http://127.0.0.1:4566"
AMI = "ami-12c6146b"  # an image id LocalStack's EC2 emulation knows; the module's validation only checks its form


def redact(text: str) -> str:
    return re.sub(r"(?<![0-9])[0-9]{12}(?![0-9])", "REDACTED_ACCOUNT", text)


def aws(*args: str) -> dict:
    env = {"PATH": subprocess.os.environ.get("PATH", ""), "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_DEFAULT_REGION": "us-east-1"}
    out = subprocess.run(["aws", "--endpoint-url", ENDPOINT, "--output", "json", *args], env=env, capture_output=True, text=True, check=True).stdout
    return json.loads(out) if out.strip() else {}


def forget_earlier_run() -> None:
    """LocalStack keeps what an earlier run made (the role and profile have fixed names): remove it first. LocalStack only."""
    for call in (
        ("iam", "remove-role-from-instance-profile", "--instance-profile-name", "example-app-ssm", "--role-name", "example-app-ssm"),
        ("iam", "delete-instance-profile", "--instance-profile-name", "example-app-ssm"),
        ("iam", "detach-role-policy", "--role-name", "example-app-ssm", "--policy-arn", "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"),
        ("iam", "delete-role", "--role-name", "example-app-ssm"),
    ):
        try:
            aws(*call)
        except subprocess.CalledProcessError:
            pass


def main() -> int:
    settings = load_target_settings(None)
    if settings.target != "localstack":
        print("TARGET must be localstack")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    forget_earlier_run()
    top = Path(tempfile.mkdtemp(prefix="ig_ec2_"))
    try:
        shutil.copytree(DEMO / "modules" / "ec2_service", top / "modules" / "ec2_service")
        work = top / "environments" / "sandbox"
        shutil.copytree(DEMO / "environments" / "sandbox", work, ignore=shutil.ignore_patterns(".terraform", "*.plan.bin"))
        for old in (work / "requests").glob("*.tfvars.json"):
            old.unlink()
        vpc = aws("ec2", "create-vpc", "--cidr-block", "10.50.0.0/16")["Vpc"]["VpcId"]
        subnet_a = aws("ec2", "create-subnet", "--vpc-id", vpc, "--cidr-block", "10.50.1.0/24")["Subnet"]["SubnetId"]
        subnet_b = aws("ec2", "create-subnet", "--vpc-id", vpc, "--cidr-block", "10.50.2.0/24")["Subnet"]["SubnetId"]
        baseline = json.loads((work / "baseline.tfvars.json").read_text(encoding="utf-8"))
        baseline.update({"vpc_id": vpc, "subnet_id": subnet_a, "ami_id": AMI})
        tr.init(settings, work)

        def write_baseline(**over) -> None:
            (work / "baseline.tfvars.json").write_text(json.dumps({**baseline, **over}), encoding="utf-8")

        def request(name: str, body: dict | None) -> None:
            path = work / "requests" / f"{name}.tfvars.json"
            if body is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(json.dumps(body, sort_keys=True), encoding="utf-8")

        def make(name: str, apply_it: bool = False) -> None:
            tr.plan(settings, work, "plan.bin", "baseline.tfvars.json")
            data = tr.show_json(settings, work, "plan.bin")
            if name:
                (OUT / f"{name}.json").write_text(redact(json.dumps(data, indent=2, sort_keys=True)) + "\n", encoding="utf-8")
                print(name, [(c["address"], c["change"]["actions"]) for c in data.get("resource_changes", []) if c["change"]["actions"] not in (["no-op"], ["read"])])
            if apply_it:
                tr.apply(settings, work, "plan.bin")

        write_baseline()
        make("ec2_baseline", apply_it=True)  # nothing exists yet: everything is a create
        rule = {"ingress_rules": {"https": {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16", "description": "web"}}}
        request("T0001", rule)
        make("ec2_rule_add")  # state = baseline; one new rule
        request("T0002", {"instance_type": "t3.small"})
        make("ec2_rule_and_resize")  # two requests at once: one rule and one resize
        request("T0001", None)
        make("ec2_resize")  # only the resize
        request("T0002", {"tags": {"Owner": "team-a"}})
        make("ec2_tagging")  # only a tag
        request("T0002", {"tags": {"Owner": "team-a"}, "instance_type": "t3.small"})
        make("ec2_resize_and_tag")
        request("T0002", None)
        request("T0003", {"ingress_rules": {"ssh": {"port": 22, "protocol": "tcp", "cidr": "10.0.0.0/8"}, **rule["ingress_rules"]}})
        make("ec2_two_rules")
        request("T0003", rule)
        make("", apply_it=True)  # the rule now exists in the state
        request("T0003", None)
        make("ec2_rule_removed")  # the request file is gone: the rule would be destroyed
        write_baseline(subnet_id=subnet_b)
        request("T0003", rule)
        make("ec2_instance_replaced")  # a new subnet forces a new instance: delete + create
    finally:
        shutil.rmtree(top, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
