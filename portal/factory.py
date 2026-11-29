"""Builds the Workflow for the live portal or for Dry mode (DEMO DATA, no network). Building makes no request."""

from __future__ import annotations

from typing import Callable

from portal.backend import PortalLive, PortalMock
from portal.store import DEFAULT_PATH, PortalStore
from portal.workflow import Workflow

DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_OLLAMA = "http://localhost:11434"


def make_workflow(dry: bool, *, env_file: str = ".env", model: str = DEFAULT_MODEL, ollama_url: str = DEFAULT_OLLAMA, bindings_path: str = "data/bindings.db",
                  store_path: str = str(DEFAULT_PATH), progress: Callable[[str], None] = lambda _: None) -> Workflow:  # fmt: skip
    if dry:
        from experiments.fake_llm import RuleBasedFakeLLM
        from experiments.plans import TemplatePlans

        from portal.apply import MockApplier
        from portal.scm import MockScm

        llm = RuleBasedFakeLLM(follows_injection=True)
        return Workflow(PortalMock(), PortalStore(":memory:"), intent_llm=llm, tf_llm=llm, plans=TemplatePlans(), progress=progress, scm=MockScm(), applier=MockApplier())
    from experiments.plans import LocalStackPlans
    from intentguard.agent.llm_client import OllamaClient
    from intentguard.target import load_target_settings

    plans = LocalStackPlans(load_target_settings(env_file))
    return Workflow(PortalLive(env_file, bindings_path), PortalStore(store_path), intent_llm=OllamaClient(model, base_url=ollama_url), tf_llm=OllamaClient(model, base_url=ollama_url), plans=plans, progress=progress)
