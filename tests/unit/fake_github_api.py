"""A fake GitHub read API for github-check and preflight: repositories with private, default_branch and permissions, and contents lookups. It records every
request (method, path, params, headers) so a test can assert that only GET was sent and where the token went. Nothing here contacts GitHub."""

from __future__ import annotations

import httpx

DEMO = "demo-owner/infra-demo"
WORKING = "demo-owner/working-repo"
GOOD = {"private": True, "default_branch": "main", "permissions": {"admin": False, "push": True, "pull": True}}


class FakeRepoApi:
    def __init__(self, repos: dict | None = None, files: dict | None = None, status: dict | None = None) -> None:
        # repos: "owner/name" -> the answer of GET /repos/owner/name; files: ("owner/name", "path") -> present; status: "owner/name" -> forced HTTP status
        self.repos = {k.lower(): v for k, v in (repos if repos is not None else {DEMO: GOOD}).items()}
        self.files = {(r.lower(), p) for r, p in (files if files is not None else {(DEMO, "environments/sandbox/main.tf")})}
        self.status = {k.lower(): v for k, v in (status or {}).items()}
        self.requests: list[tuple[str, str, dict, dict]] = []

    def client(self) -> httpx.Client:
        return httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests.append((request.method, path, dict(request.url.params), dict(request.headers)))
        parts = path.strip("/").split("/")
        if len(parts) < 3 or parts[0] != "repos":
            return httpx.Response(404, json={})
        repo = f"{parts[1]}/{parts[2]}".lower()
        if repo in self.status:
            return httpx.Response(self.status[repo], json={"message": "do not print this"})
        if repo not in self.repos:
            return httpx.Response(404, json={})
        if len(parts) == 3:
            return httpx.Response(200, json=self.repos[repo])
        if parts[3] == "branches" and len(parts) == 5 and parts[4] == "main":  # the sha of main, when the repository's answer carries one
            sha = self.repos[repo].get("branch_sha")
            return httpx.Response(200, json={"commit": {"sha": sha}}) if sha else httpx.Response(404, json={})
        if parts[3] == "contents":
            rel = "/".join(parts[4:])
            if rel == "":  # the root listing; an empty repository answers 404
                names = sorted({p.split("/")[0] for r, p in self.files if r == repo})
                return httpx.Response(200, json=[{"name": n, "type": "dir" if any(r == repo and p.startswith(n + "/") for r, p in self.files) else "file"} for n in names]) if names else httpx.Response(404, json={})
            if (repo, rel) in self.files:
                return httpx.Response(200, json={"type": "file"})
            if any(r == repo and p.startswith(rel + "/") for r, p in self.files):
                return httpx.Response(200, json=[{"type": "dir"}])
            return httpx.Response(404, json={})
        return httpx.Response(404, json={})

    @property
    def methods(self) -> set[str]:
        return {m for m, _, _, _ in self.requests}
