"""tools/e2e_live_pipeline.py on fakes only: the in-memory ServiceNow backend, a fake terraform and aws, a fake GitHub, a fake model server.
Nothing here contacts ServiceNow, GitHub, AWS or a model."""

import json
from types import SimpleNamespace

import httpx
import pytest

from portal.ec2_stack import Ec2RuleWriter
from portal.scm_github import GithubScm, GithubSettings
from tests.creds import make_token
from tests.unit.fake_aws import KEY, SECRET, TOKEN, ACCOUNT
from tests.unit.test_apply_aws import aws_env
from tests.unit.test_ec2_flow import GROUP, INSTANCE, SG_NAME, VPC, StackFake, form, make_flow
from tests.unit.test_scm_github import REPO, FakeGitHub
from tools import e2e_live_pipeline as E


def run(argv, wf, tmp_path, **kw):
    lines = []
    code = E.main(["--env-file", aws_env(tmp_path), *argv], build=lambda env_file: wf, out=lines.append, **kw)
    return code, lines


def approved_outside_the_portal(wf):
    """What `servicenow.live approve` and the approver's click do: the approval exists, the portal has not advanced yet."""
    number = wf.submit(form())[0].data["number"]
    wf.backend.human_decides(number, True)
    return number


def no_secret(lines):
    text = "\n".join(lines)
    for secret in (KEY, SECRET, TOKEN, make_token(), VPC, ACCOUNT, "vpc-", "subnet-"):
        assert secret not in text, secret


# ----- read-only: preflight and status -----


def fake_ollama(models):
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"models": [{"name": m} for m in models]})))


def preflight_wf(tmp_path, *, github=None, ready=True):
    wf, fake, stack = make_flow(tmp_path)
    wf.backend = SimpleNamespace(_live=SimpleNamespace(item=lambda: {"sys_id": "x"}))
    if github is not None:
        wf.scm = GithubScm(GithubSettings(REPO, make_token()), VPC, client=github.client(), writer=Ec2RuleWriter("example-app"))
    return wf, fake


def test_preflight_passes_when_every_layer_answers_and_prints_no_value(tmp_path):
    gh = FakeGitHub()
    gh.files[("main", "environments/sandbox/main.tf")] = b"x"
    wf, fake = preflight_wf(tmp_path, github=gh)
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["qwen2.5:3b"]), runner=fake)
    text = "\n".join(lines)
    assert code == 0 and "FAIL" not in text and "TARGET=aws" in text and "the baseline exists in the work folder" in text
    assert "GitHub is reachable with the token: default branch main" in text and "environments/sandbox" in text
    no_secret(lines)
    assert [m for m, _, _ in gh.requests] == ["GET", "GET"]  # read-only


def test_preflight_fails_and_says_what_to_fix_when_the_model_or_the_repository_content_is_missing(tmp_path):
    gh = FakeGitHub()
    wf, fake = preflight_wf(tmp_path, github=gh)
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["other:1b"]), runner=fake)
    text = "\n".join(lines)
    assert code == 1 and "ollama pull qwen2.5:3b" in text and "push infra-demo/ as the repository root first" in text
    no_secret(lines)


def test_preflight_fails_when_the_model_server_does_not_answer(tmp_path):
    wf, fake = preflight_wf(tmp_path)

    def down(request):
        raise httpx.ConnectError("refused")

    code, lines = run(["preflight"], wf, tmp_path, http=httpx.Client(transport=httpx.MockTransport(down)), runner=fake)
    assert code == 1 and any(line.startswith("FAIL") and "model server" in line for line in lines)


def test_preflight_fails_on_an_account_that_is_not_allowed_without_printing_it(tmp_path):
    wf, _ = preflight_wf(tmp_path)
    other = StackFake({}, account="999999999999")
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["qwen2.5:3b"]), runner=other)
    assert code == 1 and any(line.startswith("FAIL") and "caller identity" in line for line in lines) and "999999999999" not in "\n".join(lines)


def test_preflight_warns_when_the_baseline_has_not_been_created(tmp_path):
    wf, fake = preflight_wf(tmp_path)
    (wf.stack.plans.env_dir / "terraform.tfstate").unlink()
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["qwen2.5:3b"]), runner=fake)
    assert any(line.startswith("WARN") and "run ec2-baseline" in line for line in lines) and code == 0


def test_preflight_refuses_a_workflow_that_cannot_be_built_with_a_generic_message(tmp_path):
    from intentguard.config import ConfigError

    def broken(env_file):
        raise ConfigError("the baseline VPC is not allowed")

    lines = []
    code = E.main(["--env-file", aws_env(tmp_path), "preflight"], build=broken, out=lines.append, http=fake_ollama([]), independent=False)
    assert code == 1 and any("FAIL  the portal workflow builds: the baseline VPC is not allowed" in line for line in lines)
    assert not any("ServiceNow" in line or "GitHub" in line for line in lines)  # nothing else was looked at


def test_when_the_workflow_cannot_be_built_the_layers_that_do_not_need_it_are_still_looked_at(tmp_path, monkeypatch):
    from intentguard.config import ConfigError

    def broken(env_file):
        raise ConfigError("the VPC is not on ALLOWED_VPC_IDS: refusing")

    gh = FakeGitHub()
    gh.files[("main", "environments/sandbox/main.tf")] = b"x"
    monkeypatch.setattr(E, "_independent_backend", lambda env_file: SimpleNamespace(_live=SimpleNamespace(item=lambda: {})))
    monkeypatch.setattr(E, "_independent_scm", lambda env_file: GithubScm(GithubSettings(REPO, make_token()), VPC, client=gh.client()))
    lines = []
    code = E.main(["--env-file", aws_env(tmp_path), "preflight"], build=broken, out=lines.append, http=fake_ollama(["qwen2.5:3b"]), runner=StackFake({}))
    text = "\n".join(lines)
    assert code == 1 and "FAIL  the portal workflow builds" in text and "OK    ServiceNow is reachable" in text and "OK    the model qwen2.5:3b is installed" in text
    assert "OK    GitHub is reachable" in text and "OK    the AWS caller identity" in text


def test_status_reads_and_writes_nothing(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = wf.submit(form())[0].data["number"]
    before = list(fake.calls)
    code, lines = run(["status", number], wf, tmp_path)
    assert code == 0 and any("Approval" in line for line in lines) and fake.calls == before and wf.scm.statuses == []


# ----- the steps that write -----


def test_advance_is_a_dry_run_without_apply(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = approved_outside_the_portal(wf)
    code, lines = run(["advance", number], wf, tmp_path)
    assert code == 0 and "DRY RUN" in lines[0] and "Add --apply" in lines[0]
    assert wf.scm.status(number) is None and fake.terraform("plan") == [] and wf.scm.statuses == []


def test_advance_with_apply_opens_the_pull_request_plans_from_it_and_posts_the_status(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = approved_outside_the_portal(wf)
    code, lines = run(["advance", number, "--apply"], wf, tmp_path)
    assert code == 0 and any(line.startswith("check: done: PASS") for line in lines)
    assert wf.scm.status(number) is not None and len(fake.terraform("plan")) == 1 and wf.scm.statuses[0][1] == "success" and fake.terraform("apply") == []
    no_secret(lines)


def test_advance_prints_codes_only_when_the_plan_does_not_match(tmp_path):
    wf, fake, _ = make_flow(tmp_path, "attack_rule_wrong_port")
    number = approved_outside_the_portal(wf)
    code, lines = run(["advance", number, "--apply"], wf, tmp_path)
    text = "\n".join(lines)
    assert code == 1 and "WRONG_VALUE" in text and "10.20.0.0/16" not in text and "443" not in text


def test_sync_needs_both_flags_before_it_applies_anything(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = approved_outside_the_portal(wf)
    run(["advance", number, "--apply"], wf, tmp_path)
    wf.simulate_merge(number)
    for flags in ([], ["--apply"], ["--i-confirm-sandbox"]):
        code, lines = run(["sync", number, *flags], wf, tmp_path)
        assert "DRY RUN" in lines[0] and "Pull request state: merged" in lines[0] and fake.terraform("apply") == []
    assert wf.record(number).applied is None


def test_sync_with_both_flags_applies_the_saved_plan_verifies_and_closes(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = approved_outside_the_portal(wf)
    run(["advance", number, "--apply"], wf, tmp_path)
    wf.simulate_merge(number)
    code, lines = run(["sync", number, "--apply", "--i-confirm-sandbox"], wf, tmp_path)
    text = "\n".join(lines)
    assert code == 0 and "apply: done" in text and "verify: done" in text and "close: done" in text
    assert len(fake.terraform("apply")) == 1 and wf.record(number).closed is True
    no_secret(lines)


def test_sync_before_the_merge_waits_and_applies_nothing(tmp_path):
    wf, fake, _ = make_flow(tmp_path)
    number = approved_outside_the_portal(wf)
    run(["advance", number, "--apply"], wf, tmp_path)
    code, lines = run(["sync", number, "--apply", "--i-confirm-sandbox"], wf, tmp_path)
    assert "waiting for a reviewer" in "\n".join(lines) and fake.terraform("apply") == []


def test_cleanup_ticket_deletes_one_ticket_only_and_only_with_apply(tmp_path):
    wf, _, _ = make_flow(tmp_path)
    number = wf.submit(form())[0].data["number"]
    other = wf.submit(form())[0].data["number"]
    code, lines = run(["cleanup-ticket", number], wf, tmp_path)
    assert code == 0 and "DRY RUN" in lines[0] and wf.record(number) is not None
    code, lines = run(["cleanup-ticket", number, "--apply"], wf, tmp_path)
    assert wf.record(number) is None and wf.record(other) is not None and "deleted" in "\n".join(lines)


@pytest.mark.parametrize("bad", ["ritm0010001", "RITM1", "RITM0010001; rm", "../x", "*"])
def test_a_ticket_number_that_is_not_one_is_refused(tmp_path, bad):
    wf, fake, _ = make_flow(tmp_path)
    code, lines = run(["advance", bad, "--apply"], wf, tmp_path)
    assert code == 2 and lines == ["refused: not a ticket number"] and fake.calls == []


def test_the_tool_has_no_command_that_orders_approves_merges_or_deletes_every_test_ticket():
    import inspect

    source = inspect.getsource(E)
    for text in ("order_demo", "order_benign", "approve(", ".merge(", "live.cleanup(", "cleanup()", "--bind"):
        assert text not in source, text
    assert json.dumps(SG_NAME) and GROUP and INSTANCE


# ----- each failing layer alone makes the preflight fail (a second failure must not hide a weak check) -----


def line_status(lines, needle):
    return next(line.split()[0] for line in lines if needle in line)


def test_a_missing_model_alone_fails_the_preflight(tmp_path):
    gh = FakeGitHub()
    gh.files[("main", "environments/sandbox/main.tf")] = b"x"
    wf, fake = preflight_wf(tmp_path, github=gh)
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["other:1b"]), runner=fake)
    assert code == 1 and line_status(lines, "is installed") == "FAIL" and line_status(lines, "holds environments/sandbox") == "OK"


def test_a_repository_without_the_stack_alone_fails_the_preflight(tmp_path):
    wf, fake = preflight_wf(tmp_path, github=FakeGitHub())
    code, lines = run(["preflight"], wf, tmp_path, http=fake_ollama(["qwen2.5:3b"]), runner=fake)
    assert code == 1 and line_status(lines, "holds environments/sandbox") == "FAIL" and line_status(lines, "is installed") == "OK"


def test_a_target_other_than_aws_alone_fails_the_preflight(tmp_path):
    wf, fake = preflight_wf(tmp_path)
    lines = []
    code = E.main(["--env-file", aws_env(tmp_path, TARGET="localstack"), "preflight"], build=lambda env_file: wf, out=lines.append, http=fake_ollama(["qwen2.5:3b"]), runner=fake)
    assert code == 1 and line_status(lines, "TARGET is aws") == "FAIL"
