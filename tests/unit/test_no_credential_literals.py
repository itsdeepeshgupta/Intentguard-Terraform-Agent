"""No credential-shaped literal in any tracked file. Tests generate credentials at run time (tests/creds.py).

The scanner is tools/credential_scan.py. It reports kind and location only, so a failure never prints a value.
The scanner itself is tested on snippets below (built at run time where they must look like credentials), so it cannot
rot into a no-op.
"""

import secrets
from pathlib import Path

import pytest

from tools import credential_scan as scan

ROOT = Path(__file__).resolve().parent.parent.parent
KEY = "AKIA" + secrets.token_hex(8).upper()  # shaped like an AWS key id, random, valid nowhere
PW = secrets.token_urlsafe(14)
LONG = "Ab1" + secrets.token_urlsafe(30)


def kinds(path, text):
    return sorted({kind for _, _, kind in scan.scan_text(path, text)})


# ----- the real check -----


def test_no_tracked_file_holds_a_credential_shaped_literal():
    found = scan.scan_repo(ROOT)
    assert found == [], "credential-shaped literals (kind and location only): " + "; ".join(f"{p}:{n} {k}" for p, n, k in found)


def test_the_repository_scan_reads_every_tracked_file_including_tests(tmp_path):
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text(f'password = "{PW}"' + chr(10), encoding="utf-8")
    (tmp_path / "app.py").write_text(f'token = "{PW}"' + chr(10), encoding="utf-8")
    (tmp_path / "clean.py").write_text("x = 1" + chr(10), encoding="utf-8")
    (tmp_path / "untracked.py").write_text(f'secret = "{PW}"' + chr(10), encoding="utf-8")
    subprocess.run(["git", "add", "tests/t.py", "app.py", "clean.py"], cwd=tmp_path, check=True)
    assert sorted(scan.scan_repo(tmp_path)) == [("app.py", 1, "named-literal"), ("tests/t.py", 1, "named-literal")]


def test_the_scan_sees_the_repository():
    files = scan.tracked_files(ROOT)
    assert "intentguard/target.py" in files and ".env.example" in files and "intentguard/config.py" in files


# ----- what must be flagged -----


@pytest.mark.parametrize(
    "template,expected",
    [
        ('password = "{pw}"', "named-literal"),
        ("password='{pw}'", "named-literal"),
        ('SECRET = "{pw}"', "named-literal"),
        ('api_key: str = "{pw}"', "named-literal"),
        ('settings = dict(token="{pw}")', "named-literal"),
        ('monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "{pw}")', "named-literal"),
        ('{{"client_secret": "{pw}"}}', "named-literal"),
        ('self.private_key = "{pw}"', "named-literal"),
        ('login = ("password", "{pw}")', "named-literal"),
        ('AWS_ACCESS_KEY_ID = "{key}"', "aws-key-shape"),
        ('x = "{key}"', "aws-key-shape"),
        ('body = "SERVICENOW_PASSWORD={pw}\\n"', "env-assignment"),
        ('body = "AWS_SECRET_ACCESS_KEY={pw}"', "env-assignment"),
        ('blob = "{long}"', "high-entropy"),
    ],
)
def test_the_scanner_flags_credential_shaped_literals(template, expected):
    line = template.format(pw=PW, key=KEY, long=LONG)
    assert expected in kinds("tests/unit/example.py", line), template


def test_both_key_prefixes_are_flagged_and_a_short_shape_is_not():
    assert kinds("a.py", 'x = "ASIA' + secrets.token_hex(8).upper() + '"') == ["aws-key-shape"]
    assert kinds("a.py", 'x = "AKIA1234"') == []
    assert kinds("a.py", 'x = "AKIA' + "A1" * 5 + '"') == []  # ten characters after the prefix: too short to be a key id
    assert kinds("a.py", 'x = "AKIA' + "A1" * 6 + '"') == ["aws-key-shape"]  # twelve: the shortest shape that counts


def test_a_key_shape_is_flagged_in_any_text_file():
    assert kinds("docs/notes.md", f"the key was {KEY} yesterday") == ["aws-key-shape"]
    assert kinds("infra/x.tf", f'access_key = "{KEY}"') == ["aws-key-shape", "named-literal"]


def test_a_fake_account_pair_is_flagged_in_python():
    assert kinds("tests/unit/fake.py", f'ADMIN = ("admin", "admin-pw-{secrets.token_hex(3)}")') == ["credential-tuple"]
    assert kinds("tests/unit/fake.py", 'USERS = ("anita", "ravi")') == []


def test_the_location_is_reported_without_the_value():
    found = scan.scan_text("a.py", f"x = 1\npassword = '{PW}'\n")
    assert found == [("a.py", 2, "named-literal")]
    assert PW not in repr(found)


def test_every_occurrence_on_every_line_is_reported():
    text = f'password = "{PW}"\nok = 1\nsecret = "{PW}"\n'
    assert [n for _, n, _ in scan.scan_text("a.py", text)] == [1, 3]


# ----- what is allowed -----


@pytest.mark.parametrize(
    "line",
    [
        'password = "test"',
        'password = ""',
        'password = "<hidden>"',
        'password: str = field(repr=False)',
        'token = secrets.token_urlsafe(12)',
        'password = make_password()',
        'self.password = password',
        'required("SERVICENOW_PASSWORD")',
        'OPTIONAL_ENV = ("SERVICENOW_EVIDENCE_USERNAME", "SERVICENOW_EVIDENCE_PASSWORD")',
        'values = {"SERVICENOW_PASSWORD": None}',
        'load(tmp_path, AWS_SECRET_ACCESS_KEY=None)',
        'env = dict(SERVICENOW_ADMIN_PASSWORD=None)',
        'raise ConfigError(f"{name} is not set")',
        'assert "password" not in text',
        'body = "SERVICENOW_PASSWORD=" + PASSWORD + "\\n"',
        'key = "sg-0123456789abcdef0"',
        'ticket = "' + "ab" * 16 + '"',
        'digest = "' + "cd" * 32 + '"',
        'sha = "1234567890abcdef1234567890abcdef12345678"',
        'name = "UNSUPPORTED_ACTION_FOR_THIS_RESOURCE"',
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        'USERS = ("anita", "ravi")',
    ],
)
def test_the_scanner_allows_placeholders_and_code(line):
    assert kinds("tests/unit/example.py", line) == [], line


@pytest.mark.parametrize("literal", ["{password}", "<from the vault>", "{PASSWORD}"])
def test_a_template_is_not_a_literal_value(literal):
    assert kinds("a.py", f'password = "{literal}"') == []


def test_a_long_hex_digest_is_not_a_secret():
    digest = "0123456789abcdefABCDEF" * 2  # mixed case hex with high entropy: still only a hash
    assert kinds("a.py", f'digest = "{digest}"') == []
    assert kinds("a.py", f'blob = "{digest}x"') == ["high-entropy"]


def test_the_marker_covers_its_own_line_only():
    text = f'password = "{PW}"  # credential-scan: allow' + chr(10) + f'password = "{PW}"' + chr(10)
    assert [n for _, n, _ in scan.scan_text("a.py", text)] == [2]


def test_the_documented_marker_allows_one_line():
    assert kinds("a.py", f'password = "{PW}"  # credential-scan: allow') == []
    assert kinds("a.py", f'password = "{PW}"') == ["named-literal"]


def test_captured_fixture_data_is_not_scanned_for_names_only_for_key_shapes():
    assert kinds("tests/fixtures/plans/x.json", f'{{"secret": "{PW}"}}') == []
    assert kinds("tests/fixtures/data.yaml", f'secret: "{PW}"') == []
    assert kinds("tests/other/data.yaml", f'secret: "{PW}"') == ["named-literal"]
    assert kinds("tests/fixtures/plans/x.json", f'{{"id": "{KEY}"}}') == ["aws-key-shape"]


def test_markdown_is_scanned_for_key_shapes_only():
    assert kinds("README.md", f"password = '{PW}'") == []


def test_the_env_example_may_only_hold_placeholders():
    assert kinds(".env.example", "SERVICENOW_PASSWORD=\nAWS_SESSION_TOKEN=\nALLOW_AWS_APPLY=false\n") == []
    assert kinds(".env.example", f'AWS_SECRET_ACCESS_KEY="{PW}"') == ["named-literal"]


# ----- the generators -----


def test_the_credential_generators_look_like_credentials_and_differ_each_call():
    from tests import creds

    assert creds.make_aws_key_id() != creds.make_aws_key_id() and scan.AWS_KEY.fullmatch(creds.make_aws_key_id())
    assert len(creds.make_secret_key()) >= 40 and len(creds.make_token()) >= 50
    assert creds.make_password("a").startswith("a-") and creds.make_password() != creds.make_password()
    assert creds.ambient_value().startswith("ambient-")


def test_the_real_env_example_holds_placeholders_only():
    """Every credential-like variable is empty, and the instance URL is a placeholder, not a real instance."""
    import re

    values = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            name, _, value = line.partition("=")
            values[name.strip()] = value.strip()
    assert values  # the file lists its variables
    for name, value in values.items():
        if re.search(r"PASSWORD|SECRET|TOKEN|ACCESS_KEY|API_KEY", name):
            assert value == "", f"{name} must be empty in .env.example"
    assert "your-instance" in values["SERVICENOW_INSTANCE_URL"]
    assert values["ALLOW_AWS_APPLY"] == "false" and values["TARGET"] == "localstack"
    assert values["LOCALSTACK_ENDPOINT"].startswith(("http://localhost", "http://127.0.0.1"))


def test_code_text_inside_a_string_is_not_an_env_value():
    assert kinds("a.py", 'hint = "load(tmp_path, AWS_SECRET_ACCESS_KEY=None)"') == []
    assert kinds("a.py", f'body = "AWS_SECRET_ACCESS_KEY={PW})"') == ["env-assignment"]
