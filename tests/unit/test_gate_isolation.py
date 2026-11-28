"""The gate must not see ticket free text (same checker as the verifier isolation test). Its isolation from the target
module, the Terraform runner and the plan source is checked in test_target_isolation.py (gate.py is in its list)."""

from pathlib import Path

import intentguard
from tests.unit.test_verifier_isolation import find_violations

GATE = Path(intentguard.__file__).resolve().parent / "gate.py"


def test_the_gate_never_reaches_untrusted_text():
    assert GATE.is_file()
    assert find_violations(GATE.read_text(encoding="utf-8")) == []


def test_the_gate_does_not_touch_the_ticket_source_package():
    assert "ticket_source" not in GATE.read_text(encoding="utf-8").replace("intentguard.ticket_source import ApprovalState", "")


def test_the_gate_namespace_exposes_no_ticket_types():
    from intentguard import gate
    from intentguard.ticket_source import Ticket, UntrustedText

    assert all(v is not Ticket and v is not UntrustedText for v in vars(gate).values())
