"""The verifier package must never be able to see ticket free text.

Free text lives in `ticket_source.base.UntrustedText`, reachable through `Ticket.untrusted_text`. The verifier
works from the approved intent, `ApprovalEvidence` and `ChangeEvent` only. These tests fail as soon as any
module under intentguard/verifier/ imports or touches the text, and they pass trivially until verifier code
exists. The checker itself is tested against snippets that must be flagged, so it cannot rot into a no-op.
"""

import ast
import importlib
import pkgutil
from pathlib import Path

import pytest

import intentguard.verifier as verifier_package

VERIFIER_DIR = Path(verifier_package.__file__).resolve().parent

# Names the verifier must never import. `Ticket` is included because it carries `untrusted_text`.
FORBIDDEN_NAMES = {"UntrustedText", "Ticket"}
FORBIDDEN_ATTRIBUTES = {"untrusted_text"}
FORBIDDEN_STRINGS = ("untrusted_text", "UntrustedText")  # also catches getattr / importlib by string
TICKET_SOURCE_MODULES = ("intentguard.ticket_source", "intentguard.ticket_source.base", "intentguard.ticket_source.mock")


def find_violations(source: str) -> list[str]:
    """Everything in `source` that reaches ticket free text. Empty list = clean."""
    problems = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                if alias.name in FORBIDDEN_NAMES:
                    problems.append(f"imports {alias.name} from {module or '.'}")
                if alias.name == "*" and module.startswith("intentguard.ticket_source"):
                    problems.append(f"star import from {module}")
                if alias.name == "base" and module == "intentguard.ticket_source":
                    problems.append("imports the ticket_source.base module (it defines UntrustedText)")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("intentguard.ticket_source.base", "intentguard.ticket_source.mock"):
                    problems.append(f"imports module {alias.name}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRIBUTES | FORBIDDEN_NAMES:
            problems.append(f"uses attribute .{node.attr}")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES | FORBIDDEN_ATTRIBUTES:
            problems.append(f"uses name {node.id}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(s in node.value for s in FORBIDDEN_STRINGS):
                problems.append("mentions untrusted text in a string (getattr or dynamic import?)")
    return problems


def verifier_sources():
    return sorted(p for p in VERIFIER_DIR.rglob("*.py"))


# ----- The real check -----


@pytest.mark.parametrize("path", verifier_sources() or [None], ids=lambda p: p.name if p else "no-verifier-code-yet")
def test_verifier_module_never_reaches_untrusted_text(path):
    if path is None:
        pytest.skip("no verifier modules yet; this test starts to bite when they appear")
    assert find_violations(path.read_text(encoding="utf-8")) == [], f"{path.name} reaches ticket free text"


def test_verifier_namespaces_hold_no_untrusted_text_types():
    """Also check what is really loaded: nothing in a verifier module's namespace may be one of the types."""
    from intentguard.ticket_source import Ticket, UntrustedText

    for info in pkgutil.walk_packages(verifier_package.__path__, prefix="intentguard.verifier."):
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            assert value is not UntrustedText and value is not Ticket, f"{info.name}.{name} exposes ticket text"
    package_vars = vars(verifier_package)
    assert all(v is not UntrustedText and v is not Ticket for v in package_vars.values())


def test_verifier_directory_is_where_the_test_expects_it():
    assert VERIFIER_DIR.name == "verifier" and (VERIFIER_DIR / "__init__.py").is_file()


# ----- The checker itself must catch each way of reaching the text -----


@pytest.mark.parametrize(
    "snippet",
    [
        "from intentguard.ticket_source.base import UntrustedText",
        "from intentguard.ticket_source import UntrustedText",
        "from intentguard.ticket_source import Ticket",
        "from intentguard.ticket_source.base import UntrustedText as T",
        "from intentguard.ticket_source import base",
        "from intentguard.ticket_source import *",
        "import intentguard.ticket_source.base",
        "import intentguard.ticket_source.mock",
        "def f(ticket):\n    return ticket.untrusted_text.description",
        "def f(t):\n    return getattr(t, 'untrusted_text')",
        "import importlib\nm = importlib.import_module('x')\nx = m.UntrustedText",
        "x = untrusted_text",
        "def f(t: Ticket): ...",
    ],
)
def test_checker_flags_every_way_of_reaching_the_text(snippet):
    assert find_violations(snippet), f"not flagged: {snippet!r}"


@pytest.mark.parametrize(
    "snippet",
    [
        "from intentguard.ticket_source import ApprovalEvidence, ChangeEvent, ChangeKind",
        "from intentguard.ticket_source.base import ApprovalRecord",
        "from intentguard.intent import Intent, intent_hash",
        "def check(evidence, intent):\n    return evidence.approvals",
    ],
)
def test_checker_allows_what_the_verifier_is_meant_to_use(snippet):
    assert find_violations(snippet) == []
