"""Scan the WHOLE git history (every commit reachable from any ref) for credential-shaped literals and for paths that must never have been committed.
Read-only: it only runs git rev-list, git ls-tree and git cat-file. It never prints a value: only a short commit id, a path, a line number and a kind.

    PYTHONPATH=. .venv/bin/python tools/scan_history.py [--repo PATH]

Run it before ANY push of the working repository. Exit 0 if clean, 1 if anything was found.

- Credential scan: tools/credential_scan.scan_text on every text blob (binary blobs and blobs over 1 MB are skipped); the `credential-scan: allow` marker is
  respected exactly as the scanner does. A blob is scanned once, and reported at the OLDEST commit that holds it at that path.
- Forbidden paths: a commit that ever held a path under old_codebase/, report/, mzip/, docs/mockups/ or data/, a file named .env (not .env.example),
  a state file (*.tfstate*), or a database (*.db, *.sqlite*) is listed (names only).
Tested on a temporary git repository (fakes only). Not a substitute for a person looking at what is being pushed.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import credential_scan as scan  # noqa: E402

MAX_BYTES = 1_000_000
FORBIDDEN_PREFIXES = ("old_codebase/", "report/", "mzip/", "docs/mockups/", "data/")
FORBIDDEN_NAME = re.compile(r"(^|/)(\.env(\.(?!example$)[^/]*)?|[^/]*\.tfstate(\.[^/]*)?|[^/]*\.(db|sqlite|sqlite3))$")


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True).stdout


def forbidden(path: str) -> bool:
    return path.startswith(FORBIDDEN_PREFIXES) or bool(FORBIDDEN_NAME.search(path))


def commits(repo: Path) -> list[str]:
    """Every commit reachable from any ref, oldest first."""
    return git(repo, "rev-list", "--all", "--reverse").decode().split()


def tree_entries(repo: Path, commit: str) -> list[tuple[str, int, str]]:
    """(blob id, size, path) for every file of one commit."""
    out = git(repo, "ls-tree", "-r", "-l", "-z", commit).decode("utf-8", errors="replace")
    entries = []
    for record in out.split("\0"):
        if not record:
            continue
        meta, _, path = record.partition("\t")
        parts = meta.split()
        if len(parts) == 4 and parts[1] == "blob":
            entries.append((parts[2], int(parts[3]) if parts[3].isdigit() else 0, path))
    return entries


def read_blobs(repo: Path, ids: list[str]) -> dict[str, bytes]:
    """The content of the given blobs, read with one git cat-file --batch process."""
    if not ids:
        return {}
    proc = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], input=("\n".join(ids) + "\n").encode(), capture_output=True, check=True)
    data, position, found = proc.stdout, 0, {}
    for blob in ids:
        end = data.index(b"\n", position)
        header = data[position:end].split()
        if len(header) != 3:  # "<id> missing"
            position = end + 1
            continue
        size = int(header[2])
        found[blob] = data[end + 1 : end + 1 + size]
        position = end + 1 + size + 1
    return found


def scan_history(repo: Path) -> tuple[list[tuple[str, str, int, str]], list[tuple[str, str]], int]:
    """(credential findings as (commit, path, line, kind), forbidden paths as (commit, path), number of commits)."""
    findings: list[tuple[str, str, int, str]] = []
    paths: list[tuple[str, str]] = []
    seen_blob_path: set[tuple[str, str]] = set()
    seen_forbidden: set[str] = set()
    all_commits = commits(repo)
    for commit in all_commits:
        short = commit[:10]
        fresh: list[tuple[str, str]] = []
        for blob, size, path in tree_entries(repo, commit):
            if forbidden(path) and path not in seen_forbidden:
                seen_forbidden.add(path)  # reported once, at the oldest commit that held it
                paths.append((short, path))
            if (blob, path) in seen_blob_path or size > MAX_BYTES:
                continue
            seen_blob_path.add((blob, path))
            fresh.append((blob, path))
        contents = read_blobs(repo, sorted({b for b, _ in fresh}))
        for blob, path in fresh:
            raw = contents.get(blob, b"")
            if b"\0" in raw[:8000]:
                continue  # binary
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            for _, number, kind in scan.scan_text(path, text):
                findings.append((short, path, number, kind))
    return findings, paths, len(all_commits)


def main(argv: list[str] | None = None, *, out=print) -> int:
    parser = argparse.ArgumentParser(prog="python tools/scan_history.py")
    parser.add_argument("--repo", default=str(ROOT))
    args = parser.parse_args(argv)
    repo = Path(args.repo)
    try:
        findings, paths, count = scan_history(repo)
    except (subprocess.CalledProcessError, OSError):
        out("could not read the git history (is this a git repository?)")
        return 2
    for short, path, number, kind in findings:
        out(f"credential-shaped: {short} {path}:{number} {kind}")
    for short, path in paths:
        out(f"forbidden path: {short} {path}")
    out(f"{count} commit(s) scanned (all refs); {len(findings)} credential-shaped finding(s); {len(paths)} forbidden path(s)")
    return 1 if findings or paths else 0


if __name__ == "__main__":
    sys.exit(main())
