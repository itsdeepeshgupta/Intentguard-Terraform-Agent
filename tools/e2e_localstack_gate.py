"""One end-to-end run on LocalStack (run from the intentguard/ folder): a real plan, gated against a fixture ticket.

    PYTHONPATH=. .venv/bin/python tools/e2e_localstack_gate.py

1. a throw-away copy of infra/sg_port gets its baseline (VPC and security group, no rules) APPLIED TO LOCALSTACK only;
2. produce_plan runs init, plan, show -json with the benign tfvars (the approved rule) and with an attack tfvars;
3. the benign fixture ticket (mock source, approved by the manager) gets its intent proposed and bound in a temporary
   binding store, evidence is collected as in production, and gate() is called for each plan.
Needs LocalStack on 127.0.0.1:4566 and terraform on PATH. No ServiceNow, no AWS, no .env.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from intentguard import plan_source
from intentguard import terraform_runner as tr
from intentguard.collect import collect_evidence
from intentguard.gate import gate
from intentguard.intent import Intent, canonical_json
from intentguard.target import load_target_settings
from intentguard.verifier.bindings import BindingStore
from tests.contract.harness import MockHarness

ROOT = Path(__file__).resolve().parent.parent
APPROVED = {"protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr": "10.20.0.0/16"}
BASE = {"sg_name": "web-sg", "create_test_vpc": True}


def main() -> int:
    settings = load_target_settings(None)
    if settings.target != "localstack":
        print("TARGET must be localstack")
        return 2
    harness = MockHarness()
    ref = harness.scenario("benign_sg_port")
    intent = Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp", "port": 8443, "cidr": "10.20.0.0/16"}],
    })  # fmt: skip
    harness.inject_intent(ref, canonical_json(intent))
    work = Path(tempfile.mkdtemp(prefix="ig_e2e_"))
    try:
        with BindingStore(work / "bindings.db") as store:
            store.bind(collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user), datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc))
            evidence = collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user)
        tf = work / "tf"
        tf.mkdir()
        shutil.copy(ROOT / "infra" / "sg_port" / "main.tf", tf / "main.tf")
        shutil.copy(ROOT / "infra" / "sg_port" / ".terraform.lock.hcl", tf / ".terraform.lock.hcl")
        tr.init(settings, tf)
        (tf / "base.json").write_text(json.dumps({**BASE, "ingress_rules": {}}), encoding="utf-8")
        tr.plan(settings, tf, "base.bin", "base.json")
        tr.apply(settings, tf, "base.bin")  # LocalStack only: the runner refuses anything else
        for label, rules in (("benign tfvars", {"r1": APPROVED}), ("wider cidr tfvars", {"r1": {**APPROVED, "cidr": "0.0.0.0/0"}}), ("extra rule tfvars", {"r1": APPROVED, "r2": {**APPROVED, "from_port": 22, "to_port": 22}})):
            (tf / "vars.json").write_text(json.dumps({**BASE, "ingress_rules": rules}), encoding="utf-8")
            plan = plan_source.produce_plan(settings, tf, "vars.json")
            verdict = gate(evidence, plan)
            print(f"{label}: passed={verdict.passed} codes={list(verdict.codes)}\n  summary: {verdict.summary}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
