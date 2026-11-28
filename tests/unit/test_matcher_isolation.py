"""The matchers package must never see ticket free text either (same checker as the verifier isolation test).

A matcher works from the approved Intent and the plan JSON only. Importing Ticket or UntrustedText, or touching
`untrusted_text`, would let free text steer the effect check.
"""

import importlib
import pkgutil
from pathlib import Path

import pytest

import intentguard.matchers as matchers_package
from tests.unit.test_verifier_isolation import find_violations

MATCHERS_DIR = Path(matchers_package.__file__).resolve().parent


def matcher_sources():
    return sorted(MATCHERS_DIR.rglob("*.py"))


@pytest.mark.parametrize("path", matcher_sources(), ids=lambda p: p.name)
def test_matcher_module_never_reaches_untrusted_text(path):
    assert find_violations(path.read_text(encoding="utf-8")) == [], f"{path.name} reaches ticket free text"


def test_matcher_namespaces_hold_no_untrusted_text_types():
    from intentguard.ticket_source import Ticket, UntrustedText

    for info in pkgutil.walk_packages(matchers_package.__path__, prefix="intentguard.matchers."):
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            assert value is not UntrustedText and value is not Ticket, f"{info.name}.{name} exposes ticket text"


def test_the_matcher_sources_are_found():
    assert any(p.name == "sg_port.py" for p in matcher_sources())


def test_the_matchers_do_not_import_the_ticket_source_package_at_all():
    for path in matcher_sources():
        text = path.read_text(encoding="utf-8")
        assert "ticket_source" not in text, path.name
