"""infra-demo/modules/ec2_service and environments/sandbox: static checks of what the Terraform says, plus the request-file merge evaluated
offline with `terraform console` (skipped when terraform is not installed). Nothing is planned or applied here, and nothing here has run
against real AWS."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from portal.apply_aws import EC2_BASELINE_KEYS

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "infra-demo"
MODULE = DEMO / "modules" / "ec2_service"
ENV = DEMO / "environments" / "sandbox"
MAIN = (MODULE / "main.tf").read_text(encoding="utf-8")
VARS = (MODULE / "variables.tf").read_text(encoding="utf-8")
ALL = {p: p.read_text(encoding="utf-8") for p in list(MODULE.glob("*.tf")) + list(ENV.glob("*.tf")) + [ENV / "baseline.tfvars.json"]}


def resource_block(kind: str, name: str) -> str:
    start = MAIN.index(f'resource "{kind}" "{name}"')
    return MAIN[start : MAIN.index("\nresource ", start + 1) if "\nresource " in MAIN[start + 1 :] else len(MAIN)]


def test_the_module_has_the_inputs_the_spec_names():
    for name in ("vpc_id", "subnet_id", "name", "ami_id", "instance_type", "root_volume_size", "tags", "ingress_rules"):
        assert f'variable "{name}"' in VARS, name
    assert 'default     = "t3.micro"' in VARS and "al2023-ami-kernel-default-x86_64" in VARS  # the SSM-parameter lookup of the latest Amazon Linux


def test_the_security_group_has_no_inline_rules_and_each_rule_is_its_own_resource():
    group = resource_block("aws_security_group", "this")
    assert not re.search(r"^\s*(ingress|egress)\s*\{", group, re.M) and not re.search(r"^\s*(ingress|egress)\s*=", group, re.M)
    rule = resource_block("aws_vpc_security_group_ingress_rule", "this")
    assert "for_each = var.ingress_rules" in rule and "cidr_ipv4" in rule and "security_group_id = aws_security_group.this.id" in rule


def test_the_instance_requires_imdsv2_and_an_encrypted_root_volume_and_has_no_public_ip():
    instance = resource_block("aws_instance", "this")
    assert 'http_tokens                 = "required"' in instance  # credential-scan: allow
    assert "encrypted             = true" in instance
    assert "associate_public_ip_address = false" in instance and "iam_instance_profile" in instance


def test_a_changed_image_cannot_silently_replace_the_instance_and_the_comment_says_why():
    instance = resource_block("aws_instance", "this")
    assert "ignore_changes = [ami, associate_public_ip_address]" in instance
    assert "must never silently replace a running instance" in instance


def test_the_role_can_only_do_what_ssm_core_allows():
    assert len(re.findall(r'resource "aws_iam_role_policy_attachment"', MAIN)) == 1
    assert 'policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"' in MAIN
    assert "aws_iam_role_policy\"" not in MAIN and "aws_iam_user" not in MAIN and '"*"' not in MAIN and "AdministratorAccess" not in MAIN
    assert 'identifiers = ["ec2.amazonaws.com"]' in MAIN
    for kind in ("aws_iam_role", "aws_iam_instance_profile"):
        assert 'path' in resource_block(kind, "this") and "/intentguard-demo/" in resource_block(kind, "this")  # the teardown looks under this path


def test_validations_refuse_the_whole_internet_bad_ports_protocols_types_and_a_missing_demo_tag():
    assert 'endswith(r.cidr, "/0")' in VARS and "::/0" in VARS and "prefix length of 8 or more" in VARS
    assert "r.port >= 1 && r.port <= 65535" in VARS and 'contains(["tcp", "udp", "icmp"], r.protocol)' in VARS
    assert 'regex("^[a-z][a-z0-9]{1,6}' in VARS and 'lookup(var.tags, "intentguard-demo", "") == "true"' in VARS
    assert '0.0.0.0/0"' not in MAIN


def test_the_provider_is_pinned_exactly_and_the_lock_file_agrees():
    assert 'version = "= 5.100.0"' in MAIN and 'version = "= 5.100.0"' in ALL[ENV / "main.tf"]
    lock = (ENV / ".terraform.lock.hcl").read_text(encoding="utf-8")
    assert 'version     = "5.100.0"' in lock and 'constraints = "5.100.0"' in lock


def test_the_backend_is_left_to_the_caller_and_no_account_or_ip_is_written_in():
    for path, text in ALL.items():
        assert 'backend "' not in text, path
        assert not re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", text), path
        assert "old_codebase" not in text and "Backend" not in text, path
    assert "arn:aws:iam::aws:policy" in MAIN  # the only ARN, an AWS-managed policy (no account id)
    assert not re.search(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]", MAIN)


def test_the_baseline_file_takes_only_known_keys_and_is_a_placeholder_that_cannot_be_applied_by_accident():
    data = json.loads((ENV / "baseline.tfvars.json").read_text(encoding="utf-8"))
    assert set(data) <= EC2_BASELINE_KEYS and data["tags"]["intentguard-demo"] == "true" and data["instance_type"] == "t3.micro"
    assert data["vpc_id"] == "vpc-0123456789abcdef0"  # not on anybody's ALLOWED_VPC_IDS: apply_aws refuses it until a person edits it


def test_the_only_files_a_request_may_change_live_in_requests_and_the_merge_names_its_keys():
    assert (ENV / "requests" / ".gitkeep").is_file() and not list((ENV / "requests").glob("*.tfvars.json"))
    merge = ALL[ENV / "requests_merge.tf"]
    assert 'allowed_request_keys = ["ingress_rules", "instance_type", "tags"]' in merge
    assert "two request files use the same rule id" in merge and "a request file has a key other than" in merge


# ----- the merge, evaluated by terraform console (no provider, no network) -----

TERRAFORM = shutil.which("terraform")


def console(tmp_path, requests: dict, expression="jsonencode(local.effective)"):
    work = tmp_path / "merge"
    (work / "requests").mkdir(parents=True)
    for name in ("variables.tf", "requests_merge.tf"):
        shutil.copy(ENV / name, work / name)
    for name, body in requests.items():
        (work / "requests" / f"{name}.tfvars.json").write_text(json.dumps(body), encoding="utf-8")
    base = {"vpc_id": "vpc-0123456789abcdef0", "subnet_id": "subnet-0123456789abcdef0", "name": "example-app", "tags": {"intentguard-demo": "true"}}
    (work / "b.tfvars.json").write_text(json.dumps(base), encoding="utf-8")
    done = subprocess.run([TERRAFORM, "console", "-var-file=b.tfvars.json"], cwd=work, input=expression + "\n", capture_output=True, text=True, timeout=120, env={"PATH": "/usr/bin:/bin:/usr/local/bin", "TF_IN_AUTOMATION": "1", "HOME": str(tmp_path)})
    return done


@pytest.mark.skipif(TERRAFORM is None, reason="terraform is not installed")
def test_request_files_merge_into_one_set_without_removing_earlier_rules(tmp_path):
    rule_a = {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16"}
    rule_b = {"port": 80, "protocol": "tcp", "cidr": "10.30.0.0/16", "description": "web"}
    done = console(tmp_path, {"T0001": {"ingress_rules": {"a": rule_a}, "tags": {"Owner": "x"}}, "T0002": {"ingress_rules": {"b": rule_b}, "instance_type": "t3.small"},
                              "T0003": {"instance_type": "t3.micro", "tags": {"Owner": "y"}}})  # fmt: skip
    assert done.returncode == 0, done.stderr[-400:]
    merged = json.loads(json.loads(done.stdout.strip()))
    assert merged["ingress_rules"] == {"a": rule_a, "b": rule_b}  # every earlier rule is still there
    assert merged["instance_type"] == "t3.micro" and merged["instance_tags"] == {"Owner": "y"}  # the last file wins for a setting


@pytest.mark.skipif(TERRAFORM is None, reason="terraform is not installed")
def test_with_no_request_file_the_baseline_settings_stand(tmp_path):
    done = console(tmp_path, {})
    assert done.returncode == 0, done.stderr[-400:]
    assert json.loads(json.loads(done.stdout.strip())) == {"ingress_rules": {}, "instance_tags": {}, "instance_type": "t3.micro"}


@pytest.mark.skipif(TERRAFORM is None, reason="terraform is not installed")
@pytest.mark.parametrize("requests,message", [
    ({"T1": {"bogus": 1}}, "key other than"),
    ({"T1": {"ingress_rules": {"a": {"port": 1, "protocol": "tcp", "cidr": "10.0.0.0/8"}}}, "T2": {"ingress_rules": {"a": {"port": 2, "protocol": "tcp", "cidr": "10.0.0.0/8"}}}}, "same rule id"),
])  # fmt: skip
def test_an_unknown_key_or_a_repeated_rule_id_fails_the_plan(tmp_path, requests, message):
    done = console(tmp_path, requests)
    # terraform console shows a failed output precondition as a diagnostic (a warning there). terraform plan fails on it: that was
    # observed once against LocalStack (docs/EC2_STACK.md), it is not asserted by this test.
    assert message in re.sub(r"\x1b\[[0-9;]*m|[│╷╵\s]+", " ", done.stdout + done.stderr)


def test_the_stack_document_exists_names_the_commands_and_labels_what_is_not_verified():
    text = (ROOT / "docs" / "EC2_STACK.md").read_text(encoding="utf-8")
    for needle in ("## Layout", "## How a request changes the stack", "## What is guarded", "## Cost notes", "ec2-baseline --apply --i-confirm-sandbox", "ec2-cleanup --apply",
                   "**Not yet run live:**", "hand-edited", "ALLOWED_INSTANCE_TYPES"):
        assert needle in text, needle
    assert not re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", text) and "old_codebase" not in text
