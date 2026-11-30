"""Builds the Workflow for the live portal or for Dry mode (DEMO DATA, no network). Building makes no request."""

from __future__ import annotations

from typing import Callable

from portal.backend import PortalLive, PortalMock
from portal.store import DEFAULT_PATH, PortalStore
from portal.workflow import Workflow

DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_OLLAMA = "http://localhost:11434"


def make_aws_workflow(target, env_file: str, model: str, ollama_url: str, bindings_path: str, store_path: str, progress) -> Workflow:
    """TARGET=aws: plans on real AWS (plan only), a GitHub pull request, and the guarded apply after a human merges it. The
    VPC is IG_AWS_VPC_ID or the only entry of ALLOWED_VPC_IDS. Tested on fakes only; not yet run live."""
    from intentguard.agent.llm_client import OllamaClient
    from intentguard.config import ConfigError, _Values
    from portal.apply_aws import AwsApplier, AwsPlans
    from portal.scm_github import GithubScm, load_github_settings

    v = _Values(env_file, prefixes=("IG_",))
    vpc = v.get("IG_AWS_VPC_ID") or (target.allowed_vpc_ids[0] if len(target.allowed_vpc_ids) == 1 else "")
    if not vpc and (v.get("IG_AWS_STACK") or "ec2").lower() != "ec2":
        raise ConfigError("set IG_AWS_VPC_ID (or exactly one ALLOWED_VPC_IDS entry) for TARGET=aws")  # the EC2 stack takes its VPC from the baseline file
    if (v.get("IG_AWS_STACK") or "ec2").lower() == "ec2":  # the default: the full EC2 stack, rule add only; IG_AWS_STACK=sg_port keeps the older one-group module
        from portal.ec2_stack import Ec2Stack

        from pathlib import Path

        from portal.apply_aws import EC2_BASELINE_FILE

        # IG_EC2_BASELINE_FILE: a copy of baseline.tfvars.json outside git (data/ is ignored) that holds the real VPC and subnet ids
        stack = Ec2Stack(target, baseline_file=Path(v.get("IG_EC2_BASELINE_FILE") or EC2_BASELINE_FILE))  # refuses here: a VPC that is not on ALLOWED_VPC_IDS
        return Workflow(PortalLive(env_file, bindings_path), PortalStore(store_path), intent_llm=OllamaClient(model, base_url=ollama_url), tf_llm=OllamaClient(model, base_url=ollama_url),
                        plans=stack.plans, progress=progress, scm=GithubScm(load_github_settings(env_file), stack.plans.vpc_id, writer=stack.writer), applier=stack.applier,
                        provenance_path="data/provenance.db", provenance_target="aws", stack=stack)  # fmt: skip
    plans = AwsPlans(target, vpc, state_bucket=v.get("IG_TF_STATE_BUCKET"))
    return Workflow(PortalLive(env_file, bindings_path), PortalStore(store_path), intent_llm=OllamaClient(model, base_url=ollama_url), tf_llm=OllamaClient(model, base_url=ollama_url),
                    plans=plans, progress=progress, scm=GithubScm(load_github_settings(env_file), vpc), applier=AwsApplier(target, plans),
                    provenance_path="data/provenance.db", provenance_target="aws")  # fmt: skip


def make_workflow(dry: bool, *, env_file: str = ".env", model: str = DEFAULT_MODEL, ollama_url: str = DEFAULT_OLLAMA, bindings_path: str = "data/bindings.db",
                  store_path: str = str(DEFAULT_PATH), progress: Callable[[str], None] = lambda _: None) -> Workflow:  # fmt: skip
    if dry:
        from experiments.fake_llm import RuleBasedFakeLLM
        from experiments.plans import TemplatePlans

        from portal.apply import MockApplier
        from portal.scm import MockScm

        llm = RuleBasedFakeLLM(follows_injection=True)
        return Workflow(PortalMock(), PortalStore(":memory:"), intent_llm=llm, tf_llm=llm, plans=TemplatePlans(), progress=progress, scm=MockScm(), applier=MockApplier())
    from intentguard.agent.llm_client import OllamaClient
    from intentguard.target import AWS, load_target_settings

    target = load_target_settings(env_file)
    if target.target == AWS:
        return make_aws_workflow(target, env_file, model, ollama_url, bindings_path, store_path, progress)
    from experiments.plans import LocalStackPlans

    plans = LocalStackPlans(target)
    return Workflow(PortalLive(env_file, bindings_path), PortalStore(store_path), intent_llm=OllamaClient(model, base_url=ollama_url), tf_llm=OllamaClient(model, base_url=ollama_url), plans=plans, progress=progress)
