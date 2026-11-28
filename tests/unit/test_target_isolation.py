"""The target module (where Terraform runs) must not be reachable from the verifier or from collect.py.

The verdict may depend only on the approved intent, the approval evidence and the plan effect, never on which target
produced the plan. Same style as test_verifier_isolation.py: an AST walk over the real files, plus a check that the
walker itself flags every way of importing the module.
"""

import ast
from pathlib import Path

import pytest

import intentguard
import intentguard.verifier as verifier_package

ROOT = Path(intentguard.__file__).resolve().parent
VERIFIER_DIR = Path(verifier_package.__file__).resolve().parent
COLLECT = ROOT / "collect.py"


def imports_target(source: str) -> list[str]:
    problems = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[-1] == "target" or alias.name.endswith("intentguard.target"):
                    problems.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.split(".")[-1] == "target" or module == "intentguard.target":
                problems.append(f"from {module} import ...")
            if any(a.name == "target" for a in node.names) and module in ("intentguard", "", "."):
                problems.append("imports the target module from the package")
            if node.level and any(a.name == "target" for a in node.names):
                problems.append("relative import of the target module")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in ("intentguard.target", "target") or node.value.startswith("intentguard.target."):
                problems.append("names the target module in a string (dynamic import?)")
    return problems


MATCHERS_DIR = ROOT / "matchers"
GATE = ROOT / "gate.py"


def guarded_files():
    return sorted(VERIFIER_DIR.rglob("*.py")) + sorted(MATCHERS_DIR.rglob("*.py")) + [COLLECT, GATE]


@pytest.mark.parametrize("path", guarded_files(), ids=lambda p: p.name)
def test_nothing_guarded_imports_the_target_module(path):
    assert imports_target(path.read_text(encoding="utf-8")) == [], f"{path.name} reaches the target module"


def test_collect_exists_so_the_check_is_not_vacuous():
    assert COLLECT.is_file() and (ROOT / "target.py").is_file()
    assert VERIFIER_DIR not in (ROOT / "target.py").parents


@pytest.mark.parametrize(
    "snippet",
    [
        "import intentguard.target",
        "import intentguard.target as t",
        "from intentguard.target import load_target_settings",
        "from intentguard import target",
        "from . import target",
        "from .target import TargetSettings",
        "import importlib\nimportlib.import_module('intentguard.target')",
    ],
)
def test_the_walker_flags_every_way_of_importing_it(snippet):
    assert imports_target(snippet), f"not flagged: {snippet!r}"


def test_the_walker_leaves_unrelated_imports_alone():
    assert imports_target("from intentguard.config import ConfigError\nimport os") == []


def imports_runner(source: str) -> list[str]:
    """The Terraform runner builds the child environment from the target module, so it is guarded the same way."""
    problems = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            problems += [a.name for a in node.names if a.name.endswith(("terraform_runner", "plan_source", "provenance_store"))]
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").endswith(("terraform_runner", "plan_source", "provenance_store")) or any(a.name in ("terraform_runner", "plan_source", "provenance_store") for a in node.names):
                problems.append(node.module or "from-import")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and ("terraform_runner" in node.value or "plan_source" in node.value or "provenance_store" in node.value):
            problems.append("string mention")
    return problems


@pytest.mark.parametrize("path", guarded_files(), ids=lambda p: p.name)
def test_nothing_guarded_imports_the_terraform_runner(path):
    assert imports_runner(path.read_text(encoding="utf-8")) == [], f"{path.name} reaches the terraform runner"


@pytest.mark.parametrize(
    "snippet",
    ["import intentguard.terraform_runner", "from intentguard.terraform_runner import plan", "from intentguard import terraform_runner", "x = 'intentguard.terraform_runner'", "from intentguard.plan_source import produce_plan", "from intentguard.provenance_store import ProvenanceStore", "from intentguard import plan_source"],
)
def test_the_runner_walker_flags_every_way_of_importing_it(snippet):
    assert imports_runner(snippet)


def test_the_matchers_directory_is_where_the_test_expects_it_and_is_not_empty():
    assert (MATCHERS_DIR / "__init__.py").is_file() and (MATCHERS_DIR / "sg_port.py").is_file()
    assert any(p.name == "sg_port.py" for p in guarded_files())
