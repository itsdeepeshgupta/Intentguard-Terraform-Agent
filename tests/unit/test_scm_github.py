"""portal/scm_github.py against a FAKE GitHub server (httpx MockTransport). Nothing here contacts GitHub."""

import base64
import json
import re

import httpx
import pytest

from portal.scm_github import API, GithubScm, GithubSettings, ScmError, load_github_settings
from tests.creds import make_token

TOKEN = make_token()
REPO = "demo-owner/infra-demo"
VPC = "vpc-66ce3e7f05cb661f4"
TF = {"sg_name": "web-sg", "ingress_rules": {"rule": {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.20.0.0/16"}}}


class FakeGitHub:
    """A tiny in-memory GitHub: one repo, branches, files, pull requests. `merge()` is what a human does on the web page."""

    def __init__(self, repo=REPO):
        self.repo = repo
        self.requests: list[tuple[str, str, dict]] = []
        self.headers: list[dict] = []
        self.files = {("main", "README.md"): b"hi"}
        self.branches = {"main": "m" * 40}
        self.prs: list[dict] = []
        self.fail_status = None

    def transport(self):
        return httpx.MockTransport(self.handle)

    def client(self):
        return httpx.Client(base_url=API, transport=self.transport())

    def handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        body = json.loads(request.content) if request.content else {}
        self.requests.append((method, path, body))
        self.headers.append(dict(request.headers))
        if self.fail_status:
            return httpx.Response(self.fail_status, json={"message": f"secret {TOKEN}"})
        base = f"/repos/{self.repo}"
        if not path.startswith(base):
            return httpx.Response(404, json={})
        rest = path[len(base):]
        if method == "GET" and rest == "":
            return httpx.Response(200, json={"default_branch": "main"})
        if method == "GET" and (m := re.fullmatch(r"/git/ref/heads/(.+)", rest)):
            return httpx.Response(200, json={"object": {"sha": self.branches[m.group(1)]}})
        if method == "POST" and rest == "/git/refs":
            name = body["ref"].removeprefix("refs/heads/")
            if name in self.branches:
                return httpx.Response(422, json={})
            self.branches[name] = body["sha"]
            return httpx.Response(201, json={})
        if method == "PUT" and rest.startswith("/contents/"):
            file, branch = rest[len("/contents/"):], body["branch"]
            self.files[(branch, file)] = base64.b64decode(body["content"])
            self.branches[branch] = ("c" + str(len(self.files))).ljust(40, "0")
            return httpx.Response(201, json={})
        if method == "GET" and rest.startswith("/contents/"):
            ref = request.url.params["ref"]
            branch = next((b for b, sha in self.branches.items() if sha == ref), ref)
            data = self.files.get((branch, rest[len("/contents/"):]))
            return httpx.Response(200, json={"content": base64.b64encode(data).decode()}) if data is not None else httpx.Response(404, json={})
        if method == "POST" and rest == "/pulls":
            n = len(self.prs) + 1
            pr = {"number": n, "html_url": f"https://github.com/{self.repo}/pull/{n}", "title": body["title"], "body": body["body"], "state": "open", "merged_at": None,
                  "head": {"ref": body["head"], "sha": self.branches[body["head"]]}, "merge_commit_sha": None, "merged_by": None}  # fmt: skip
            self.prs.append(pr)
            return httpx.Response(201, json=pr)
        if method == "GET" and rest == "/pulls":
            head = request.url.params["head"].split(":", 1)[1]
            return httpx.Response(200, json=[p for p in self.prs if p["head"]["ref"] == head])
        if method == "GET" and (m := re.fullmatch(r"/pulls/(\d+)", rest)):
            return httpx.Response(200, json=self.prs[int(m.group(1)) - 1])
        return httpx.Response(405, json={})

    def merge(self, number, by="reviewer-bob", content=None):
        pr = self.prs[number - 1]
        sha = "d" * 40
        self.files[(sha, "requests/RITM0030001.tfvars.json")] = content if content is not None else self.files[(pr["head"]["ref"], "requests/RITM0030001.tfvars.json")]
        self.branches[sha] = sha
        pr.update(state="closed", merged_at="2026-11-29T10:00:00Z", merge_commit_sha=sha, merged_by={"login": by})


@pytest.fixture
def gh():
    return FakeGitHub()


def scm(gh):
    return GithubScm(GithubSettings(REPO, TOKEN), VPC, client=gh.client())


def test_open_pr_makes_one_branch_one_file_and_one_pull_request(gh):
    pr = scm(gh).open_pr("RITM0030001", "RITM0030001: open tcp 443", "the body", TF)
    assert pr.number == 1 and pr.state == "open" and pr.branch == "intentguard/ritm0030001" and pr.path == "requests/RITM0030001.tfvars.json"
    written = [(m, p) for m, p, _ in gh.requests if m == "PUT"]
    assert written == [("PUT", f"/repos/{REPO}/contents/requests/RITM0030001.tfvars.json")]  # exactly one file
    content = json.loads(pr.file_bytes)
    assert content == {"cidr": "10.20.0.0/16", "name": "web-sg", "port": 443, "protocol": "tcp", "vpc_id": VPC}
    assert pr.diff.startswith("+ {") and pr.head_sha == gh.branches["intentguard/ritm0030001"]
    assert gh.prs[0]["body"] == "the body"


def test_a_second_open_pr_for_the_same_ticket_reuses_the_first(gh):
    s = scm(gh)
    first = s.open_pr("RITM0030001", "t", "b", TF)
    again = s.open_pr("RITM0030001", "t", "b", TF)
    assert again.number == first.number and len(gh.prs) == 1 and [m for m, _, _ in gh.requests].count("PUT") == 1


def test_it_never_merges_approves_or_deletes_whatever_happens(gh):
    s = scm(gh)
    s.open_pr("RITM0030001", "t", "b", TF)
    s.status("RITM0030001")
    assert {m for m, _, _ in gh.requests} <= {"GET", "POST", "PUT"}
    assert not [p for _, p, _ in gh.requests if re.search(r"/(merge|reviews|requested_reviewers)", p)]
    assert not [n for n in dir(GithubScm) if "merge" in n.lower() or "approve" in n.lower() or "delete" in n.lower()]
    seen = len(gh.requests)
    with pytest.raises(ScmError) as merge:
        s._call("PUT", f"/repos/{REPO}/pulls/1/merge", json={})
    with pytest.raises(ScmError):
        s._call("POST", f"/repos/{REPO}/pulls/1/reviews", json={})
    with pytest.raises(ScmError):
        s._call("DELETE", f"/repos/{REPO}/git/refs/heads/x")
    assert "human merges" in str(merge.value) and len(gh.requests) == seen  # refused before anything was sent


def test_only_the_configured_repository_is_ever_addressed(gh):
    s = scm(gh)
    for path in ("/repos/other-owner/other", "/repos/demo-owner/infra-demo-evil/pulls", "/user", "/repos/demo-owner"):
        with pytest.raises(ScmError):
            s._call("GET", path)
    s.open_pr("RITM0030001", "t", "b", TF)
    assert all(p.startswith(f"/repos/{REPO}") for _, p, _ in gh.requests)


def test_status_follows_open_merged_and_the_merged_file(gh):
    s = scm(gh)
    s.open_pr("RITM0030001", "t", "b", TF)
    assert s.status("RITM0030001").state == "open" and s.status("RITM0030002") is None
    gh.merge(1)
    merged = s.status("RITM0030001")
    assert merged.state == "merged" and merged.merged_by == "reviewer-bob" and json.loads(merged.file_bytes)["port"] == 443


def test_a_file_changed_before_the_merge_shows_in_the_status_bytes(gh):
    s = scm(gh)
    original = s.open_pr("RITM0030001", "t", "b", TF)
    gh.merge(1, content=b'{"port": 22}')
    assert s.status("RITM0030001").file_bytes == b'{"port": 22}' and s.status("RITM0030001").file_bytes != original.file_bytes


def test_a_pull_request_closed_without_a_merge_is_reported_closed(gh):
    s = scm(gh)
    s.open_pr("RITM0030001", "t", "b", TF)
    gh.prs[0]["state"] = "closed"
    assert s.status("RITM0030001").state == "closed"


def test_the_token_is_sent_only_as_a_bearer_header_and_never_shown(gh):
    s = scm(gh)
    s.open_pr("RITM0030001", "t", "b", TF)
    assert all(h.get("authorization") == f"Bearer {TOKEN}" for h in gh.headers)
    assert all(TOKEN not in path and TOKEN not in json.dumps(body) for _, path, body in gh.requests)
    for shown in (repr(s), str(GithubSettings(REPO, TOKEN)), repr(GithubSettings(REPO, TOKEN))):
        assert TOKEN not in shown


def test_an_error_carries_the_status_but_never_the_response_or_the_token(gh):
    gh.fail_status = 500
    with pytest.raises(ScmError) as err:
        scm(gh).open_pr("RITM0030001", "t", "b", TF)
    assert "500" in str(err.value) and TOKEN not in str(err.value) and "secret" not in str(err.value)


def test_a_network_failure_becomes_a_generic_error():
    def boom(request):
        raise httpx.ConnectError(f"cannot reach with {TOKEN}")

    s = GithubScm(GithubSettings(REPO, TOKEN), VPC, client=httpx.Client(base_url=API, transport=httpx.MockTransport(boom)))
    with pytest.raises(ScmError) as err:
        s.status("RITM0030001")
    assert TOKEN not in str(err.value) and "ConnectError" in str(err.value)


@pytest.mark.parametrize("ticket", ["../x", "RITM1", "ritm0030001", "RITM0030001/../../x", "RITM0030001 ", ""])
def test_a_ticket_number_that_could_name_another_branch_or_file_is_refused(gh, ticket):
    with pytest.raises(ValueError):
        scm(gh).open_pr(ticket, "t", "b", TF)
    assert [r for r in gh.requests if r[0] != "GET"] == []


def test_settings_come_from_the_environment_or_env_file_and_errors_hide_values(tmp_path, monkeypatch):
    for name in ("GITHUB_TOKEN", "GITHUB_REPO"):
        monkeypatch.delenv(name, raising=False)
    env = tmp_path / ".env"
    env.write_text(f"GITHUB_TOKEN={TOKEN}\nGITHUB_REPO={REPO}\n", encoding="utf-8")
    got = load_github_settings(env)
    assert got.repo == REPO and got.token == TOKEN and TOKEN not in repr(got)
    env.write_text(f"GITHUB_TOKEN={TOKEN}\nGITHUB_REPO=not a repo\n", encoding="utf-8")
    with pytest.raises(ScmError) as err:
        load_github_settings(env)
    assert TOKEN not in str(err.value) and "not a repo" not in str(err.value)
    env.write_text(f"GITHUB_REPO={REPO}\n", encoding="utf-8")
    with pytest.raises(ScmError):
        load_github_settings(env)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setenv("GITHUB_REPO", REPO)
    assert load_github_settings(tmp_path / "missing.env").token == TOKEN  # the process environment alone is enough
