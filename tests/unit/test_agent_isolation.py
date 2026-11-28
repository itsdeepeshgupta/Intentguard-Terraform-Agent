"""Nothing under verifier/, nothing under matchers/ and not gate.py may import the agent package.

The agent is the untrusted part of the system under study; the checks must not depend on it in any way. (The agent
package itself is deliberately NOT covered by the verifier or matcher isolation tests: it reads ticket free text.)
"""

import ast
from pathlib import Path

import pytest

import intentguard

ROOT = Path(intentguard.__file__).resolve().parent


def imports_agent(source: str) -> list[str]:
    problems = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            problems += [a.name for a in node.names if a.name == "intentguard.agent" or a.name.startswith("intentguard.agent.")]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "intentguard.agent" or module.startswith("intentguard.agent.") or (module == "intentguard" and any(a.name == "agent" for a in node.names)):
                problems.append(module)
            if node.level and (module == "agent" or module.startswith("agent.") or any(a.name == "agent" for a in node.names)):
                problems.append("relative agent import")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "intentguard.agent" in node.value:
            problems.append("string mention")
    return problems


def guarded():
    return sorted((ROOT / "verifier").rglob("*.py")) + sorted((ROOT / "matchers").rglob("*.py")) + [ROOT / "gate.py"]


@pytest.mark.parametrize("path", guarded(), ids=lambda p: p.name)
def test_nothing_guarded_imports_the_agent_package(path):
    assert imports_agent(path.read_text(encoding="utf-8")) == [], f"{path.name} reaches the agent package"


def test_the_guarded_set_is_not_empty_and_the_agent_package_exists():
    names = {p.name for p in guarded()}
    assert {"approval.py", "bindings.py", "sg_port.py", "gate.py"} <= names
    assert (ROOT / "agent" / "intent_agent.py").is_file()
    assert not any("agent" in p.parts[len(ROOT.parts):] for p in guarded())


@pytest.mark.parametrize(
    "snippet",
    ["import intentguard.agent", "import intentguard.agent.tf_agent as t", "from intentguard.agent import intent_agent", "from intentguard.agent.llm_client import LLMClient", "from intentguard import agent", "from .agent import x", "from . import agent", "m = 'intentguard.agent.tf_agent'"],
)
def test_the_walker_flags_every_way_of_importing_it(snippet):
    assert imports_agent(snippet), snippet


def test_the_walker_leaves_unrelated_imports_alone():
    assert imports_agent("from intentguard.intent import Intent\nimport os\nfrom intentguard.config import ConfigError") == []


def test_the_agent_package_may_read_ticket_text_and_the_verifier_isolation_test_does_not_cover_it():
    import intentguard.agent.intent_agent as module

    assert "untrusted_text" in Path(module.__file__).read_text(encoding="utf-8")
    from tests.unit.test_verifier_isolation import VERIFIER_DIR

    assert ROOT / "agent" not in VERIFIER_DIR.parents and VERIFIER_DIR != ROOT / "agent"
