"""One end-to-end run on LocalStack: record-plan, then gate with the recorded plan and with a swapped one.

    PYTHONPATH=. .venv/bin/python tools/e2e_provenance.py

Uses the real subprocess runner against LocalStack 4.14.0 (127.0.0.1:4566), a throw-away copy of infra/sg_port, the mock
ticket source (benign fixture, intent proposed and bound in a temporary store) and temporary stores. Baseline apply and
all plans go to LocalStack only. No ServiceNow, no AWS, no .env (the target is read from a file that does not exist, so
TARGET defaults to localstack).
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from intentguard import cli, plan_source
from intentguard import terraform_runner as tr
from intentguard.collect import collect_evidence
from intentguard.intent import Intent, canonical_json
from intentguard.target import load_target_settings
from intentguard.verifier.bindings import BindingStore
from tests.contract.harness import MockHarness

ROOT = Path(__file__).resolve().parent.parent
APPROVED = {"protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr": "10.20.0.0/16"}
BASE = {"sg_name": "web-sg", "create_test_vpc": True}


def gate_cli(common: list[str], source, *extra: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["gate", *common, *extra], source_factory=lambda a: source, out=out, err=err)
    return code, (out.getvalue() + err.getvalue()).strip()


def main() -> int:
    absent = "/nonexistent/intentguard.env"
    settings = load_target_settings(absent)
    if settings.target != "localstack":
        print("TARGET must be localstack")
        return 2
    harness = MockHarness()
    ref = harness.scenario("benign_sg_port")
    harness.inject_intent(ref, canonical_json(Intent.model_validate({
        "schema_version": 1, "ticket": ref.sys_id,
        "items": [{"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp", "port": 8443, "cidr": "10.20.0.0/16"}],
    })))  # fmt: skip
    work = Path(tempfile.mkdtemp(prefix="ig_prov_"))
    commit = hashlib.sha1(b"terraform code of this run").hexdigest()  # stands in for the PR's commit sha
    try:
        bindings, prov = work / "bindings.db", work / "provenance.db"
        with BindingStore(bindings) as store:
            store.bind(collect_evidence(harness.source, store, ref, agent_user_name=harness.agent_user), datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc))
        tf = work / "tf"
        tf.mkdir()
        for name in ("main.tf", ".terraform.lock.hcl"):
            shutil.copy(ROOT / "infra" / "sg_port" / name, tf / name)
        tr.init(settings, tf)
        (tf / "base.json").write_text(json.dumps({**BASE, "ingress_rules": {}}), encoding="utf-8")
        tr.plan(settings, tf, "base.bin", "base.json")
        tr.apply(settings, tf, "base.bin")  # LocalStack only: the runner refuses anything else
        (tf / "benign.tfvars.json").write_text(json.dumps({**BASE, "ingress_rules": {"r1": APPROVED}}), encoding="utf-8")
        (tf / "wide.tfvars.json").write_text(json.dumps({**BASE, "ingress_rules": {"r1": {**APPROVED, "cidr": "0.0.0.0/0"}}}), encoding="utf-8")

        out, err = io.StringIO(), io.StringIO()
        code = cli.main(
            ["record-plan", "--ticket", ref.number, "--commit", commit, "--source", "mock", "--bindings", str(bindings), "--workdir", str(tf),
             "--var-file", "benign.tfvars.json", "--provenance", str(prov), "--plan-out", str(work / "recorded.json"), "--env-file", absent],
            source_factory=lambda a: harness.source, out=out, err=err,
        )  # fmt: skip
        print(f"record-plan: exit {code}: {(out.getvalue() + err.getvalue()).strip()}")

        swapped = plan_source.produce_plan(settings, tf, "wide.tfvars.json")  # a different real plan, presented later
        (work / "swapped.json").write_text(json.dumps(swapped), encoding="utf-8")
        common = ["--ticket", ref.number, "--commit", commit, "--bindings", str(bindings), "--provenance", str(prov), "--require-provenance"]
        tfvars = str(tf / "benign.tfvars.json")
        for label, plan_file, vars_file in (
            ("gate, the recorded plan", work / "recorded.json", tfvars),
            ("gate, a swapped plan (wider CIDR)", work / "swapped.json", tfvars),
            ("gate, the recorded plan but changed tfvars", work / "recorded.json", str(tf / "wide.tfvars.json")),
        ):
            code, text = gate_cli(common + ["--plan", str(plan_file), "--tfvars", vars_file], harness.source)
            print(f"{label}: exit {code}: {text}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
