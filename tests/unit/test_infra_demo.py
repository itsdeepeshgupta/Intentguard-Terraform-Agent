"""infra-demo/ (the synthetic repo content): static checks on the workflow and the module. Nothing is run."""

import re
from pathlib import Path

import yaml

DEMO = Path(__file__).resolve().parents[2] / "infra-demo"
WORKFLOW = DEMO / ".github" / "workflows" / "intentguard-check.yml"
MAIN = DEMO / "sg_port" / "main.tf"


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_every_action_is_pinned_to_a_full_commit_sha():
    uses = re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text(encoding="utf-8"))
    assert len(uses) == 3 and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses)


def test_permissions_are_minimal_and_the_trigger_is_not_pull_request_target():
    data = workflow()
    text = WORKFLOW.read_text(encoding="utf-8")
    assert data["permissions"] == {} and "pull_request_target" not in text
    job = data["jobs"]["check"]
    assert job["permissions"] == {"contents": "read", "id-token": "write"} and job["runs-on"][0] == "self-hosted"  # credential-scan: allow
    assert set(data[True]["pull_request"]["types"]) == {"opened", "synchronize", "reopened"}


def test_no_secret_or_untrusted_value_is_interpolated_into_a_shell_script():
    for step in workflow()["jobs"]["check"]["steps"]:
        script = step.get("run", "")
        assert "${{" not in script, step.get("name")  # values reach scripts through env: only
        assert "echo" not in script or "secret" not in script.lower()
        assert "set -x" not in script


def test_the_job_never_applies_and_the_gate_failure_fails_the_job():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "terraform apply" not in text and "-auto-approve" not in text and "continue-on-error" not in text
    assert "intentguard.cli gate" in text and "--require-provenance" not in text  # provenance lives with the portal host


def test_the_module_takes_the_five_variables_tags_everything_and_refuses_a_world_open_network():
    text = MAIN.read_text(encoding="utf-8")
    for name in ("vpc_id", "name", "port", "protocol", "cidr"):
        assert f'variable "{name}"' in text
    assert '"intentguard-demo" = "true"' in text and ">= 8" in text and "0.0.0.0/0" not in text
    assert 'ip_protocol       = each.value.protocol' in text


def test_the_requests_folder_exists_and_the_lock_file_is_present():
    assert (DEMO / "requests").is_dir() and (DEMO / "sg_port" / ".terraform.lock.hcl").is_file()
    assert "state" in (DEMO / ".gitignore").read_text(encoding="utf-8") or "tfstate" in (DEMO / ".gitignore").read_text(encoding="utf-8")
