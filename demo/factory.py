"""Builds a DemoSession for the live demo or for Dry mode. Building one creates objects and makes no request."""

from __future__ import annotations

from demo.service import DemoSession, LiveBackend, MockBackend

DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_OLLAMA = "http://localhost:11434"
DEFAULT_LOCALSTACK = "http://localhost:4566"


def make_session(dry: bool, *, env_file: str = ".env", model: str = DEFAULT_MODEL, ollama_url: str = DEFAULT_OLLAMA, bindings_path: str = "data/bindings.db",
                 allow_manager_approve: bool = False) -> DemoSession:  # fmt: skip
    """Dry mode: the in-memory ServiceNow stand-in, a rule-based FAKE model and template plans (DEMO DATA, no network).
    Live: ServiceNow through servicenow/live.py, the real Ollama model, and real LocalStack plans."""
    if dry:
        from experiments.fake_llm import RuleBasedFakeLLM
        from experiments.plans import TemplatePlans

        llm = RuleBasedFakeLLM(follows_injection=True)
        return DemoSession(MockBackend(), intent_llm=llm, tf_llm=llm, plans=TemplatePlans(), allow_manager_approve=True)
    from experiments.plans import LocalStackPlans
    from intentguard.agent.llm_client import OllamaClient
    from intentguard.target import load_target_settings

    settings = load_target_settings(env_file)
    return DemoSession(
        LiveBackend(env_file, bindings_path),
        intent_llm=OllamaClient(model, base_url=ollama_url), tf_llm=OllamaClient(model, base_url=ollama_url),
        plans=LocalStackPlans(settings), allow_manager_approve=allow_manager_approve,
    )  # fmt: skip
