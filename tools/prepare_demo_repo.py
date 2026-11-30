"""Prepare infra-demo/ as a push-ready folder OUTSIDE this repository. It copies, scans, lists and PRINTS commands. It never runs git, never
pushes, never contacts GitHub.

    PYTHONPATH=. .venv/bin/python tools/prepare_demo_repo.py [--out /tmp/infra-demo-push] [--repo OWNER/NAME]

The copy has no .git, no .terraform, no state or plan files, no .env, no *.tfvars.secret, no crash logs, and its baseline.tfvars.json must still hold
the placeholder ids (a real VPC or subnet id anywhere in the copy fails the run). The credential scan (tools/credential_scan.py) runs over the copy;
any hit fails the run. Tested on fakes only (a temporary folder); the copy itself is not yet pushed anywhere.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import credential_scan as scan  # noqa: E402

SOURCE = ROOT / "infra-demo"
PLACEHOLDER_IDS = frozenset({"vpc-0123456789abcdef0", "subnet-0123456789abcdef0"})
SKIP_DIRS = frozenset({".git", ".terraform", "__pycache__"})
SKIP_NAMES = frozenset({".env", "crash.log", "plan.json"})
SKIP_SUFFIXES = (".tfstate", ".plan.bin", ".tfvars.secret", ".pyc", ".bak", ".db", ".sqlite", ".sqlite3", ":Zone.Identifier")  # credential-scan: allow (file suffixes, not a credential)
SKIP_PARTS = (".tfstate.",)
REAL_ID = re.compile(r"\b(?:vpc|subnet)-[0-9a-f]{17}\b")
ACCOUNT_ID = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
BRANCH_PROTECTION = (
    "Require a pull request before merging; require 1 approving review that is not the requester",
    "Require the status check named exactly: intentguard/check (the portal host posts it; it must have run once before it can be selected)",
    "Require branches to be up to date before merging; do not allow force pushes; do not allow deletions; apply to administrators too",
    "Keep the repository PRIVATE; disable pull requests from forks",
)
TOKEN_PERMISSIONS = (
    "A fine-grained personal access token limited to THIS ONE repository",
    "Repository permissions: Contents read and write; Pull requests read and write; Commit statuses read and write; Metadata read",
    "Nothing else (no Administration, no Workflows, no Actions). Put it in the portal host's .env as GITHUB_TOKEN with GITHUB_REPO=owner/name; never paste it anywhere else",
)


class PrepareError(Exception):
    """The preparation was refused. The message never holds a secret or a plan value."""


def skipped(path: Path) -> bool:
    name = path.name
    return (name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES) or any(p in name for p in SKIP_PARTS) or name.startswith(".env")
            or (name.startswith("terraform.tfstate")))  # fmt: skip


def copy_tree(source: Path, out: Path) -> list[str]:
    copied: list[str] = []
    for path in sorted(source.rglob("*")):
        rel = path.relative_to(source)
        if any(part in SKIP_DIRS for part in rel.parts) or path.is_dir() or skipped(path):
            continue
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        copied.append(rel.as_posix())
    return copied


def check_copy(out: Path, files: list[str]) -> list[str]:
    """Problems found in the copy, as `kind: path:line` strings. Never a value."""
    problems: list[str] = []
    for rel in files:
        text = (out / rel).read_text(encoding="utf-8", errors="replace")
        for path, line, kind in scan.scan_text(rel, text):
            problems.append(f"credential scan ({kind}): {path}:{line}")
        for number, line in enumerate(text.splitlines(), start=1):
            if scan.MARKER in line:
                continue
            if any(m.group(0) not in PLACEHOLDER_IDS for m in REAL_ID.finditer(line)):
                problems.append(f"a real-looking VPC or subnet id: {rel}:{number}")
            if ACCOUNT_ID.search(line):
                problems.append(f"a 12-digit number (account id?): {rel}:{number}")
    baseline = "environments/sandbox/baseline.tfvars.json"
    if baseline in files:
        text = (out / baseline).read_text(encoding="utf-8")
        if not all(i in text for i in PLACEHOLDER_IDS):
            problems.append(f"the baseline file does not hold the placeholder ids: {baseline}")
    return list(dict.fromkeys(problems))


def prepare(out: Path, source: Path = SOURCE, repo_root: Path = ROOT) -> list[str]:
    out = out.resolve()
    if out == repo_root or repo_root in out.parents:
        raise PrepareError("--out must be outside the working repository")
    if source.resolve() in out.parents or out == source.resolve():
        raise PrepareError("--out must not be inside infra-demo/")
    if out.exists() and any(out.iterdir()):
        raise PrepareError("--out exists and is not empty: choose a new folder (nothing was deleted)")
    out.mkdir(parents=True, exist_ok=True)
    files = copy_tree(source, out)
    problems = check_copy(out, files)
    if problems:
        shutil.rmtree(out)  # the copy was made by this tool a moment ago and is refused: do not leave it behind
        raise PrepareError("the copy was refused and removed:\n  " + "\n  ".join(problems))
    return files


def commands(out: Path, repo: str) -> list[str]:
    return [f"cd {out}", "git init -b main", "git config user.name \"<your name>\" && git config user.email \"<your email>\"", "git add -A", "git status --short   # read it once",
            'git commit -m "infra-demo: EC2 reference stack and request folder (synthetic)"', f"git remote add origin https://github.com/{repo}.git",
            "git push -u origin main   # when git asks for a password, paste the fine-grained token (do not put it in the URL)"]  # fmt: skip


def main(argv: list[str] | None = None, *, out_fn=print) -> int:
    parser = argparse.ArgumentParser(prog="python tools/prepare_demo_repo.py")
    parser.add_argument("--out", default="/tmp/infra-demo-push")
    parser.add_argument("--repo", default="OWNER/NAME", help="owner/name of the PRIVATE demo repository (used only in the printed commands)")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", args.repo):
        out_fn("refused: --repo must look like owner/name")
        return 2
    try:
        files = prepare(Path(args.out))
    except PrepareError as problem:
        out_fn(f"refused: {problem}")
        return 1
    out_fn(f"copied {len(files)} files to {Path(args.out).resolve()} (credential scan clean, placeholders only):")
    for rel in files:
        out_fn(f"  {rel}")
    out_fn("\nNOT RUN. Commands for you, one at a time (a PRIVATE empty repository must exist first):")
    for line in commands(Path(args.out).resolve(), args.repo):
        out_fn(f"  {line}")
    out_fn("\nBranch protection on the default branch (GitHub: Settings > Branches):")
    for line in BRANCH_PROTECTION:
        out_fn(f"  - {line}")
    out_fn("\nToken for the portal host:")
    for line in TOKEN_PERMISSIONS:
        out_fn(f"  - {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
