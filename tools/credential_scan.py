"""Find credential-shaped literals in tracked source files. Reports kind and location only, never a value.

Used by tests/unit/test_no_credential_literals.py and runnable by hand from intentguard/:
    .venv/bin/python tools/credential_scan.py

Rules
- aws-key-shape      an AWS access key id shape (AKIA/ASIA plus 12 or more capitals and digits), in any tracked text file.
- named-literal      a string literal assigned to, passed with, or keyed by a name that contains password, passwd, secret,
                     token, api key, access key, private key or credential, in code and config files (.py, .tf, .yaml,
                     .yml, .toml, .cfg, .ini, .sh and .env.example).
- env-assignment     NAME=value inside a string, where NAME ends in PASSWORD, SECRET, TOKEN, ACCESS_KEY or API_KEY (a
                     written-out .env body), in .py files.
- credential-tuple   a constant of the form NAME = ("user", "value") in .py files: a fake account written out as a pair.
- high-entropy       a long string literal with letters and digits and high entropy, in .py files.
Allowed: the documented placeholders below, an upper-case environment variable NAME as the literal, a literal that is
empty or a template (starts with "{" or "<"), and any line carrying the marker `credential-scan: allow`.
Generate test credentials at run time (secrets.token_urlsafe) instead of writing them down.
"""

from __future__ import annotations

import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

PLACEHOLDERS = frozenset(
    {"", "test", "<hidden>", "changeme", "change-me", "example", "placeholder", "password", "secret", "token", "none", "null", "x", "xxx", "***", "redacted"}
)
AWS_DOC_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"  # the example id in AWS's own documentation
MARKER = "credential-scan: allow"
CODE_SUFFIXES = (".py", ".tf", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".sh")
SKIP_PREFIXES = ("tests/fixtures/",)  # captured plans and ticket JSON: data, scanned only for key shapes

AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b")
NAMED = re.compile(
    r"""(?ix)
    (?P<name>[A-Za-z0-9_.\-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[A-Za-z0-9_.\-]*)
    (?:["']?\s*[:=]|\s*:\s*[\w\[\], |.]+=|["']\s*,)\s*
    (?P<q>["'])(?P<lit>[^"'\n]*)(?P=q)
    """
)
ENV_ASSIGN = re.compile(r"[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|ACCESS_KEY|API_KEY)=(?P<v>[^\s\"'\\{<$]+)")
PAIR = re.compile(r"^\s*[A-Z][A-Z0-9_]*\s*=\s*\(\s*(['\"])[^'\"\n]+\1\s*,\s*(['\"])(?P<second>[^'\"\n]+)\2\s*\)\s*(?:#.*)?$")
PAIR_HINT = re.compile(r"(?i)pw|pass|secret|sentinel|token|key")
STRING = re.compile(r"(['\"])((?:(?!\1).)*)\1")
QUOTED = re.compile(r"""["']([A-Za-z0-9+_=-]{24,})["']""")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")  # an environment variable NAME has at least one underscore
HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _named_ok(literal: str) -> bool:
    text = literal.strip()
    return (
        literal.lower() in PLACEHOLDERS
        or literal == AWS_DOC_EXAMPLE
        or bool(ENV_NAME.fullmatch(literal))
        or literal.startswith(("{", "<"))
        or text.startswith("+")  # the text between two string pieces of a concatenation, not a literal value
        or text.endswith("+")
    )


def _entropy_hit(literal: str) -> bool:
    return (
        not HEX_ONLY.fullmatch(literal)
        and any(c.isdigit() for c in literal)
        and any(c.isupper() for c in literal)
        and any(c.islower() for c in literal)
        and entropy(literal) >= 4.0
    )


def scan_text(path: str, text: str) -> list[tuple[str, int, str]]:
    """(path, line number, kind) for every finding in one file's text."""
    findings: list[tuple[str, int, str]] = []
    is_code = path.endswith(CODE_SUFFIXES) or path.endswith(".env.example")
    skip_named = path.startswith(SKIP_PREFIXES)
    for number, line in enumerate(text.split("\n"), 1):
        if MARKER in line:
            continue
        for match in AWS_KEY.finditer(line):
            if match.group(0) != AWS_DOC_EXAMPLE:
                findings.append((path, number, "aws-key-shape"))
        if not is_code or skip_named:
            continue
        for match in NAMED.finditer(line):
            if not _named_ok(match.group("lit")):
                findings.append((path, number, "named-literal"))
        if path.endswith(".py"):
            for string in STRING.finditer(line):  # only inside a string literal: NAME=None in code is not a credential
                for match in ENV_ASSIGN.finditer(string.group(2)):
                    if not _named_ok(match.group("v").rstrip("),;]}")):  # code text such as "NAME=None)" is not a value
                        findings.append((path, number, "env-assignment"))
            pair = PAIR.match(line)
            if pair and PAIR_HINT.search(pair.group("second")) and not _named_ok(pair.group("second")):
                findings.append((path, number, "credential-tuple"))
            for match in QUOTED.finditer(line):
                if _entropy_hit(match.group(1)):
                    findings.append((path, number, "high-entropy"))
    return findings


def tracked_files(root: Path) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [name for name in out.decode("utf-8").split("\0") if name]


def scan_repo(root: Path) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    for name in tracked_files(root):
        if name.endswith((".pdf", ".png", ".jpg", ".db", ".lock")):
            continue
        try:
            text = (root / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        findings.extend(scan_text(name, text))
    return findings


if __name__ == "__main__":
    found = scan_repo(Path(__file__).resolve().parent.parent)
    for path, number, kind in found:
        print(f"{path}:{number}: {kind}")
    print(f"{len(found)} finding(s)")
    sys.exit(1 if found else 0)
