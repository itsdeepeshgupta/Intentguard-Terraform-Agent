"""GitHub as the source-control backend (REST over httpx). Tested on a fake GitHub server only: **not yet run against GitHub.**

Rules:
- GITHUB_TOKEN and GITHUB_REPO come from the environment (or the .env file) and nowhere else. The token is hidden in repr and
  str, is sent only in the Authorization header, and never appears in an error, a log line, the ticket or the dashboard.
- Only the repository named in GITHUB_REPO is ever addressed: every request path must start with /repos/<that repo>.
- One pull request per ticket, on a branch named from the ticket (intentguard/<ticket>). It writes exactly one file, the
  request file requests/<ticket>.tfvars.json, and nothing else.
- This class has no merge, no approve, no force-push and no delete: a human merges. It only polls the status.
"""

from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from intentguard.config import ConfigError, _Values
from portal.demo_vars import SgWriter, request_file_name
from portal.scm import STATUS_CONTEXT, PullRequest, diff_text, status_description

API = "https://api.github.com"
_REPO = re.compile(r"(?!\.+/)[A-Za-z0-9_.-]{1,100}/(?!\.+$)[A-Za-z0-9_.-]{1,100}")  # used with fullmatch; "." and ".." are not an owner or a name (path traversal)


class ScmError(ConfigError):
    """A GitHub call failed or was refused. Fixed text and a status code only: never a token, a header or a response body."""


def normalise_repo(value: str, variable: str) -> str:
    """owner/name from "owner/name", "https://github.com/owner/name", the same with a trailing ".git" or "/", or "git@github.com:owner/name.git".
    Refused: any other host or scheme, a user:token@ part, a port, a query or fragment, an extra path segment, a dots-only owner or name. The message
    names the VARIABLE only: the value is never echoed (it could hold a token)."""

    def refuse() -> None:
        raise ScmError(f"{variable} must be owner/name or https://github.com/owner/name (a trailing .git or / is fine; git@github.com:owner/name.git too)")

    text = (value or "").strip()
    if not text:
        refuse()
    if text.startswith("git@"):
        match = re.fullmatch(r"git@github\.com:(.+)", text)
        if match is None:
            refuse()
        path = match.group(1)
    elif "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError:
            refuse()
        if parts.scheme.lower() != "https" or parts.netloc.lower() != "github.com" or "?" in text or "#" in text or not parts.path.startswith("/"):
            refuse()
        path = parts.path[1:]
    else:
        path = text
    if path.endswith("/"):
        path = path[:-1]
    if path.endswith(".git"):
        path = path[:-4]
    if not _REPO.fullmatch(path):
        refuse()
    return path


@dataclass(frozen=True)
class GithubSettings:
    repo: str  # GITHUB_REPO: the DEMO INFRA repository, the only one the portal writes to
    token: str = field(repr=False)
    source_repo: str = ""  # GITHUB_REPO2 (alias GITHUB_SOURCE_REPO): the WORKING repository, never written to by the portal; optional

    def __str__(self) -> str:
        return f"GithubSettings(repo={self.repo!r})"


def load_github_settings(env_file: str | Path | None = ".env") -> GithubSettings:
    """GITHUB_REPO (demo infra repo), GITHUB_REPO2 (working repo, optional; alias GITHUB_SOURCE_REPO) and one GITHUB_TOKEN used for both. Every message is fixed text:
    no value, repository name or token is ever echoed."""
    v = _Values(env_file, prefixes=("GITHUB_",))
    raw_repo, raw_second, raw_alias, token = v.get("GITHUB_REPO"), v.get("GITHUB_REPO2"), v.get("GITHUB_SOURCE_REPO"), v.get("GITHUB_TOKEN")
    if not token:
        raise ScmError("GITHUB_TOKEN is not set (see .env.example)")
    if not raw_repo:
        raise ScmError("GITHUB_REPO is not set (see .env.example)")
    repo = normalise_repo(raw_repo, "GITHUB_REPO")
    second = normalise_repo(raw_second, "GITHUB_REPO2") if raw_second else ""
    alias = normalise_repo(raw_alias, "GITHUB_SOURCE_REPO") if raw_alias else ""
    if second and alias and second.lower() != alias.lower():
        raise ScmError("GITHUB_REPO2 and GITHUB_SOURCE_REPO (an alias of GITHUB_REPO2) are both set and differ: set only GITHUB_REPO2")
    second = second or alias
    if second and second.lower() == repo.lower():
        raise ScmError("GITHUB_REPO2 (alias GITHUB_SOURCE_REPO) and GITHUB_REPO name the same repository: the working repository must never be the one the portal writes to")
    return GithubSettings(repo=repo, token=token, source_repo=second)


class GithubScm:
    label = "github"

    def __init__(self, settings: GithubSettings, vpc_id: str, *, client: httpx.Client | None = None, writer=None) -> None:
        self._s, self._vpc = settings, vpc_id
        self._writer = writer or SgWriter(vpc_id)  # decides the file a request writes and where it lives in the repository
        self._http = client or httpx.Client(base_url=API, timeout=30.0)
        self._base = f"/repos/{settings.repo}"

    def __repr__(self) -> str:
        return f"GithubScm(repo={self._s.repo!r})"

    # ----- the one place a request is made -----

    def _call(self, method: str, path: str, *, ok: tuple[int, ...] = (200, 201), params: dict | None = None, json: dict | None = None) -> httpx.Response:
        source = self._s.source_repo
        if source and (path.lower() == f"/repos/{source}".lower() or path.lower().startswith(f"/repos/{source}/".lower())):
            raise ScmError("refused: the working repository (GITHUB_REPO2) is never addressed by the portal")
        if method not in ("GET", "POST", "PUT") or not (path == self._base or path.startswith(self._base + "/")):
            raise ScmError("refused: only this repository may be addressed, and only to read, create a branch, write the request file or open a pull request")
        if re.search(r"/pulls/[0-9]+/(merge|reviews|requested_reviewers)", path):
            raise ScmError("refused: a human merges and reviews")
        try:
            response = self._http.request(method, path, params=params, json=json, headers={"Authorization": f"Bearer {self._s.token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        except httpx.HTTPError as problem:
            raise ScmError(f"github could not be reached ({type(problem).__name__})") from None
        if response.status_code not in ok:
            raise ScmError(f"github answered {response.status_code} to {method} {path.split('/', 3)[-1][:40]}")
        return response

    def _branch(self, ticket: str) -> str:
        request_file_name(ticket)  # validates the ticket number
        return f"intentguard/{ticket.lower()}"

    def _find(self, ticket: str, state: str = "all") -> dict | None:
        owner = self._s.repo.split("/")[0]
        rows = self._call("GET", f"{self._base}/pulls", params={"head": f"{owner}:{self._branch(ticket)}", "state": state, "per_page": 5}).json()
        return rows[0] if isinstance(rows, list) and rows else None

    def _file(self, path: str, ref: str) -> bytes:
        data = self._call("GET", f"{self._base}/contents/{path}", params={"ref": ref}).json()
        return base64.b64decode(data.get("content", "")) if isinstance(data, dict) else b""

    def _to_pr(self, row: dict, path: str) -> PullRequest:
        merged = bool(row.get("merged_at"))
        state = "merged" if merged else ("closed" if row.get("state") == "closed" else "open")
        head = str(row["head"]["sha"])
        ref = str(row.get("merge_commit_sha") or head) if merged else head
        data = self._file(path, ref)
        user = (row.get("merged_by") or {}).get("login", "") if merged else ""
        return PullRequest(int(row["number"]), str(row["html_url"]), str(row["title"]), str(row.get("body") or ""), str(row["head"]["ref"]), diff_text(data) if data else "",
                           state=state, merged_by=str(user), path=path, head_sha=head, file_bytes=data)  # fmt: skip

    # ----- the ScmBackend interface -----

    def open_pr(self, ticket: str, title: str, body: str, tfvars: dict) -> PullRequest:
        path, branch = self._writer.path(ticket), self._branch(ticket)
        data = self._writer.render(tfvars, ticket)
        existing = self._find(ticket)
        if existing is not None:
            return self._to_pr(existing, path)  # one pull request per ticket
        base = self._call("GET", self._base).json()["default_branch"]
        sha = self._call("GET", f"{self._base}/git/ref/heads/{base}").json()["object"]["sha"]
        self._call("POST", f"{self._base}/git/refs", ok=(201, 422), json={"ref": f"refs/heads/{branch}", "sha": sha})  # 422: the branch exists already
        self._call("PUT", f"{self._base}/contents/{path}", json={"message": f"{ticket}: request file", "content": base64.b64encode(data).decode("ascii"), "branch": branch})
        row = self._call("POST", f"{self._base}/pulls", json={"title": title, "head": branch, "base": base, "body": body}).json()
        return self._to_pr(row, path)

    def status(self, ticket: str) -> PullRequest | None:
        row = self._find(ticket)
        if row is None:
            return None
        full = self._call("GET", f"{self._base}/pulls/{int(row['number'])}").json()  # the list view has no merged_by or merge_commit_sha
        return self._to_pr(full, self._writer.path(ticket))

    def post_status(self, sha: str, passed: bool, codes: tuple[str, ...]) -> None:
        """The commit status `intentguard/check` on one commit: success or failure, a fixed sentence and reason codes only. It never
        merges, approves or deletes anything: it is the only thing this method does."""
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ScmError("refused: a commit status goes on a full commit id")
        self._call("POST", f"{self._base}/statuses/{sha}", json={"state": "success" if passed else "failure", "context": STATUS_CONTEXT,
                                                                   "description": status_description(passed, tuple(codes))})  # fmt: skip
