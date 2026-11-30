"""tools/scan_history.py on a temporary git repository: a planted credential shape (built at run time), planted forbidden paths, a clean history, a side branch,
a file removed later, binary and large files. Nothing here touches the real repository or a network."""

import subprocess
from pathlib import Path

import pytest

from tests.creds import make_aws_key_id
from tools import scan_history as H

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def run(repo, *args):
    return subprocess.run([*GIT, *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    run(tmp_path, "init", "-q", "-b", "main")
    return tmp_path


def commit(repo, files: dict, message="c", *, delete=()):
    for rel, body in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body if isinstance(body, bytes) else body.encode())
    for rel in delete:
        (repo / rel).unlink()
    run(repo, "add", "-A", "-f")
    run(repo, "commit", "-q", "-m", message)
    return run(repo, "rev-parse", "HEAD")[:10]


def scan(repo):
    lines = []
    code = H.main(["--repo", str(repo)], out=lines.append)
    return code, lines


def test_a_clean_history_exits_zero(repo):
    commit(repo, {"a.py": "x = 1\n", "docs/readme.md": "hello\n", ".env.example": "TOKEN=\n"})
    commit(repo, {"b.py": "y = 2\n"})
    code, lines = scan(repo)
    assert code == 0 and lines == ["2 commit(s) scanned (all refs); 0 credential-shaped finding(s); 0 forbidden path(s)"]


def test_a_planted_key_shape_is_reported_by_commit_path_line_and_kind_never_by_value(repo):
    key = make_aws_key_id()
    first = commit(repo, {"ok.py": "x = 1\n"})
    second = commit(repo, {"src/config.py": f"a = 1\nkey = '{key}'\n"})
    code, lines = scan(repo)
    assert code == 1 and f"credential-shaped: {second} src/config.py:2 aws-key-shape" in lines and first not in " ".join(lines[:-1])
    assert key not in "\n".join(lines) and key[4:] not in "\n".join(lines)


def test_a_key_removed_in_a_later_commit_is_still_found_in_the_history(repo):
    key = make_aws_key_id()
    bad = commit(repo, {"s.py": f"k = '{key}'\n"})
    commit(repo, {"s.py": "k = None\n"}, "remove it")
    code, lines = scan(repo)
    assert code == 1 and f"credential-shaped: {bad} s.py:1 aws-key-shape" in lines
    assert not scan_head_only_would_find(repo)  # a scan of the current tree alone would have missed it


def scan_head_only_would_find(repo):
    from tools import credential_scan as scan_tree

    return scan_tree.scan_repo(repo)


def test_a_key_that_exists_only_on_a_side_branch_is_found(repo):
    commit(repo, {"a.py": "x = 1\n"})
    run(repo, "checkout", "-q", "-b", "side")
    bad = commit(repo, {"s.py": f"k = '{make_aws_key_id()}'\n"})
    run(repo, "checkout", "-q", "main")
    code, lines = scan(repo)
    assert code == 1 and any(line.startswith(f"credential-shaped: {bad} s.py:1") for line in lines)


def test_the_allow_marker_is_respected_like_the_scanner_does(repo):
    commit(repo, {"s.py": f"k = '{make_aws_key_id()}'  # credential-scan: allow\n"})
    assert scan(repo)[0] == 0


def test_the_same_blob_is_reported_once_at_its_oldest_commit(repo):
    body = f"k = '{make_aws_key_id()}'\n"
    first = commit(repo, {"s.py": body})
    commit(repo, {"other.txt": "x"})
    code, lines = scan(repo)
    assert [line for line in lines if line.startswith("credential-shaped")] == [f"credential-shaped: {first} s.py:1 aws-key-shape"]


@pytest.mark.parametrize("path", ["old_codebase/x.py", "report/a.txt", "mzip/z.txt", "docs/mockups/m.txt", "data/bindings.txt", ".env", "sub/.env", ".env.local", "x.tfstate", "terraform.tfstate.backup",
                                  "data.db", "a/b.sqlite", "a/b.sqlite3"])  # fmt: skip
def test_a_forbidden_path_is_listed_by_name_even_when_it_was_deleted_later(repo, path):
    bad = commit(repo, {path: "nothing secret here\n"})
    commit(repo, {"ok.py": "x = 1\n"}, delete=[path])
    code, lines = scan(repo)
    assert code == 1 and f"forbidden path: {bad} {path}" in lines


@pytest.mark.parametrize("path", [".env.example", "docs/env.md", "dataset/x.txt", "reports/x.txt", "my.database", "environment.py", "notes/old_codebase.md"])
def test_ordinary_paths_that_look_similar_are_not_listed(repo, path):
    commit(repo, {path: "x\n"})
    assert scan(repo)[0] == 0


def test_binary_and_large_files_are_skipped_not_read(repo):
    key = make_aws_key_id()
    commit(repo, {"b.bin": b"\0\1\2" + key.encode(), "big.txt": ("x" * 1_000_001) + "\n" + key + "\n"})  # the key is on its own line: only the size limit keeps it from being found
    assert scan(repo)[0] == 0


def test_a_file_under_the_size_limit_is_read(repo):
    key = make_aws_key_id()
    commit(repo, {"med.txt": ("x\n" * 400_000) + key + "\n"})  # 800 KB
    code, lines = scan(repo)
    assert code == 1 and any(" med.txt:400001 aws-key-shape" in line for line in lines)


def test_a_directory_that_is_not_a_repository_exits_two(tmp_path):
    lines = []
    assert H.main(["--repo", str(tmp_path / "nope")], out=lines.append) == 2 and "could not read" in lines[0]


def test_the_scanner_is_read_only(repo):
    commit(repo, {"a.py": "x = 1\n"})
    before = run(repo, "for-each-ref")
    status = run(repo, "status", "--porcelain")
    scan(repo)
    assert run(repo, "for-each-ref") == before and run(repo, "status", "--porcelain") == status
    source = Path(H.__file__).read_text(encoding="utf-8")
    for word in ('"push"', '"commit"', '"add"', '"remote"', '"config"', '"checkout"'):
        assert word not in source, word
