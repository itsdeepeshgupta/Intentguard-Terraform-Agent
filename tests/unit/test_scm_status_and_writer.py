"""GitHub commit status `intentguard/check` and the pluggable request writer of portal/scm_github.py, against the FAKE GitHub server of
test_scm_github.py. Nothing here contacts GitHub."""

import json

import httpx
import pytest

from portal.ec2_stack import Ec2RuleWriter
from portal.scm_github import GithubScm, GithubSettings, ScmError
from tests.unit.test_scm_github import REPO, TF, TOKEN, VPC, FakeGitHub

SHA = "d" * 40


class StatusGitHub(FakeGitHub):
    def __init__(self):
        super().__init__()
        self.statuses = []

    def handle(self, request):
        if request.method == "POST" and request.url.path.startswith(f"/repos/{self.repo}/statuses/"):
            body = json.loads(request.content)
            self.requests.append((request.method, request.url.path, body))
            self.headers.append(dict(request.headers))
            if self.fail_status:
                return httpx.Response(self.fail_status, json={"message": f"secret {TOKEN}"})
            self.statuses.append((request.url.path.rsplit("/", 1)[1], body))
            return httpx.Response(201, json={})
        return super().handle(request)


def scm(gh, writer=None):
    return GithubScm(GithubSettings(REPO, TOKEN), VPC, client=gh.client(), writer=writer)


def test_a_success_status_is_one_post_with_the_context_state_and_a_fixed_sentence():
    gh = StatusGitHub()
    scm(gh).post_status(SHA, True, ())
    assert gh.statuses == [(SHA, {"state": "success", "context": "intentguard/check", "description": "IntentGuard: the approval and the plan match"})]
    assert [m for m, _, _ in gh.requests] == ["POST"] and gh.requests[0][1] == f"/repos/{REPO}/statuses/{SHA}"


def test_a_failure_status_carries_reason_codes_only():
    gh = StatusGitHub()
    scm(gh).post_status(SHA, False, ("WRONG_VALUE", "open 22 to 0.0.0.0/0", "HASH_MISMATCH"))
    (_, body) = gh.statuses[0]
    assert body["state"] == "failure" and body["description"] == "IntentGuard blocked: WRONG_VALUE,HASH_MISMATCH"
    assert "0.0.0.0" not in json.dumps(body) and TOKEN not in json.dumps(body)


@pytest.mark.parametrize("bad", ["", "abc", "d" * 39, "D" * 40, "d" * 40 + "/../merge", None, 5])
def test_a_status_goes_only_on_a_full_lower_case_commit_id(bad):
    gh = StatusGitHub()
    with pytest.raises(ScmError):
        scm(gh).post_status(bad, True, ())
    assert gh.requests == []


def test_the_token_is_only_in_the_authorization_header_when_a_status_is_posted():
    gh = StatusGitHub()
    scm(gh).post_status(SHA, True, ())
    assert gh.headers[0]["authorization"] == f"Bearer {TOKEN}" and TOKEN not in json.dumps(gh.statuses)


def test_a_github_error_on_the_status_is_a_fixed_message_without_the_response_body():
    gh = StatusGitHub()
    gh.fail_status = 403
    with pytest.raises(ScmError) as caught:
        scm(gh).post_status(SHA, True, ())
    assert TOKEN not in str(caught.value) and "403" in str(caught.value)


def test_there_is_still_no_merge_review_or_delete_and_a_status_for_another_repository_is_refused():
    gh = StatusGitHub()
    s = scm(gh)
    for bad in (f"/repos/{REPO}/pulls/1/merge", f"/repos/{REPO}/pulls/1/reviews", "/repos/someone-else/infra/statuses/" + SHA):
        with pytest.raises(ScmError):
            s._call("POST", bad)
    with pytest.raises(ScmError):
        s._call("DELETE", f"/repos/{REPO}/git/refs/heads/main")
    with pytest.raises(ScmError):
        s._call("PATCH", f"/repos/{REPO}/pulls/1")
    assert gh.requests == []
    assert not hasattr(s, "merge") and not hasattr(s, "approve") and not hasattr(s, "delete")


def test_the_pull_request_writes_the_stack_request_file_at_the_stack_path_and_reads_it_back():
    gh = StatusGitHub()
    s = scm(gh, writer=Ec2RuleWriter("example-app"))
    tf = {**TF, "sg_name": "example-app-sg"}
    pr = s.open_pr("RITM0010001", "t", "b", tf)
    assert pr.path == "environments/sandbox/requests/RITM0010001.tfvars.json" and json.loads(pr.file_bytes) == {"ingress_rules": {"ritm0010001": {"port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16"}}}
    again = s.status("RITM0010001")
    assert again.file_bytes == pr.file_bytes and again.head_sha == pr.head_sha
    puts = [(m, p) for m, p, _ in gh.requests if m == "PUT"]
    assert puts == [("PUT", f"/repos/{REPO}/contents/environments/sandbox/requests/RITM0010001.tfvars.json")]  # the one file, nothing else


def test_without_a_writer_the_older_request_file_is_still_written_at_the_repository_root():
    gh = StatusGitHub()
    pr = scm(gh).open_pr("RITM0010001", "t", "b", TF)
    assert pr.path == "requests/RITM0010001.tfvars.json" and json.loads(pr.file_bytes)["vpc_id"] == VPC
