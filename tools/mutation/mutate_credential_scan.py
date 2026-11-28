"""Mutation checks for tools/credential_scan.py (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_credential_scan.py
Each mutation blinds the scanner in one way; a test must fail (CAUGHT). MISSED = the test is too weak.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

M = [
    ("the AWS key shape is never matched", [('AWS_KEY = re.compile(r"\\b(?:AKIA|ASIA)[0-9A-Z]{12,}\\b")', 'AWS_KEY = re.compile(r"\\bNEVERMATCHES\\b")')]),
    ("only AKIA keys are matched (not ASIA)", [("(?:AKIA|ASIA)", "(?:AKIA)")]),
    ("a short key shape is enough", [("[0-9A-Z]{12,}", "[0-9A-Z]{2,}")]),
    ("the AWS documentation example is not allowed", [("            if match.group(0) != AWS_DOC_EXAMPLE:\n                findings.append((path, number, \"aws-key-shape\"))", "            findings.append((path, number, \"aws-key-shape\"))")]),
    ("named literals are never reported", [('            if not _named_ok(match.group("lit")):\n                findings.append((path, number, "named-literal"))', "            pass")]),
    ("the name 'password' is not a credential name", [("(?:password|passwd|secret|token|", "(?:passwd|secret|token|")]),
    ("the name 'secret' is not a credential name", [("(?:password|passwd|secret|token|", "(?:password|passwd|token|")]),
    ("the name 'token' is not a credential name", [("secret|token|api[_-]?key", "secret|api[_-]?key")]),
    ("the name 'access key' is not a credential name", [("|access[_-]?key|", "|")]),
    ("the name 'private key' is not a credential name", [("|private[_-]?key|", "|")]),
    ("the name matching is case-sensitive", [("(?ix)", "(?x)")]),
    ("the equals sign is not an assignment", [('(?:["\']?\\s*[:=]|', '(?:["\']?\\s*[:]|')]),
    ("the colon is not an assignment (dict keys)", [('(?:["\']?\\s*[:=]|', '(?:["\']?\\s*[=]|')]),
    ("annotated assignments are skipped", [("|\\s*:\\s*[\\w\\[\\], |.]+=", "")]),
    ("the name-comma-literal form is skipped", [("|[\"']\\s*,)\\s*", ")\\s*")]),
    ("the placeholder 'test' is not allowed", [('{"", "test", "<hidden>",', '{"", "<hidden>",')]),
    ("any upper-case literal is allowed (an AKIA-shaped literal passes as a name)", [('ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")', 'ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]*")')]),
    ("templates are not allowed", [('        or literal.startswith(("{", "<"))\n', "")]),
    ("an empty literal is reported", [('{"", "test",', '{"test",')]),
    ("the marker allows nothing", [("        if MARKER in line:\n            continue\n", "")]),
    ("the marker allows the rest of the file", [("        if MARKER in line:\n            continue\n", "        if MARKER in line:\n            break\n")]),
    ("env assignments inside strings are not reported", [('                    if not _named_ok(match.group("v").rstrip("),;]}")):  # code text such as "NAME=None)" is not a value\n                        findings.append((path, number, "env-assignment"))', "                    pass")]),
    ("code punctuation after an env value is not stripped", [('match.group("v").rstrip("),;]}")', 'match.group("v")')]),
    ("PASSWORD is not an env-assignment name", [("(?:PASSWORD|SECRET|TOKEN|ACCESS_KEY|API_KEY)=", "(?:SECRET|TOKEN|ACCESS_KEY|API_KEY)=")]),
    ("account pairs are not reported", [('            if pair and PAIR_HINT.search(pair.group("second")) and not _named_ok(pair.group("second")):', "            if False:")]),
    ("every pair is reported", [('PAIR_HINT.search(pair.group("second")) and ', "")]),
    ("high-entropy strings are not reported", [('                if _entropy_hit(match.group(1)):\n                    findings.append((path, number, "high-entropy"))', "                pass")]),
    ("the entropy threshold is far too high", [("entropy(literal) >= 4.0", "entropy(literal) >= 9.0")]),
    ("hex strings are reported as secrets", [("        not HEX_ONLY.fullmatch(literal)\n        and ", "        ")]),
    ("code files are not scanned for names", [("        if not is_code or skip_named:\n            continue", "        if True:\n            continue")]),
    ("fixtures are scanned for names too", [("    skip_named = path.startswith(SKIP_PREFIXES)", "    skip_named = False")]),
    ("only the first finding per line is kept", [("    return findings\n\n\ndef tracked_files", "    return list({(p, n): (p, n, k) for p, n, k in findings}.values())\n\n\ndef tracked_files")]),
    ("line numbers start at zero", [("enumerate(text.split(\"\\n\"), 1)", "enumerate(text.split(\"\\n\"), 0)")]),
    ("the repository scan finds nothing", [("        findings.extend(scan_text(name, text))", "        pass")]),
    ("the repository scan skips test files", [("        if name.endswith((\".pdf\", \".png\", \".jpg\", \".db\", \".lock\")):", "        if name.endswith((\".pdf\", \".png\", \".jpg\", \".db\", \".lock\")) or name.startswith(\"tests/\"):")]),
    ("the .env.example is not treated as a config file", [('    is_code = path.endswith(CODE_SUFFIXES) or path.endswith(".env.example")', "    is_code = path.endswith(CODE_SUFFIXES)")]),
    ("a finding reports the value", [("findings.append((path, number, \"named-literal\"))", "findings.append((path, number, \"named-literal \" + match.group(\"lit\")))")]),
]

sys.exit(run("tools/credential_scan.py", ["tests/unit/test_no_credential_literals.py"], M))
