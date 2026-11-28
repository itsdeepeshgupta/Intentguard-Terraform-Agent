import pathlib
import subprocess
import sys

APPROVAL = pathlib.Path("intentguard/verifier/approval.py")
BINDINGS = pathlib.Path("intentguard/verifier/bindings.py")
COLLECT = pathlib.Path("intentguard/collect.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
ADAPTER = pathlib.Path("intentguard/ticket_source/servicenow.py")
LIVE = pathlib.Path("servicenow/live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (APPROVAL, BINDINGS, COLLECT, MOCK, ADAPTER, LIVE)}

VERDICT = ["tests/unit/test_approval_verdict.py", "tests/unit/test_binding_store.py", "tests/contract/test_verifier_scenarios.py"]
SOURCES = ["tests/contract/test_ticket_source_contract.py", "tests/unit/test_mock_tickets.py", "tests/unit/test_servicenow_writes.py"]
LIVE_TESTS = ["tests/unit/test_live.py"]

WRITES = '''    writes = [e for e in evidence.history
              if e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]  # fmt: skip'''

M = [
    # ----- the new reason code -----
    ("INTENT_REWRITTEN: the check is not run", APPROVAL, "        _approval_checks(evidence) | intent_reasons | _intent_history_checks(evidence)\n", "        _approval_checks(evidence) | intent_reasons\n", VERDICT),
    ("INTENT_REWRITTEN: zero writes with an intent present is accepted", APPROVAL, "        return {Reason.INTENT_REWRITTEN} if present else set()", "        return set()", VERDICT),
    ("INTENT_REWRITTEN: zero writes and no intent is flagged too", APPROVAL, "        return {Reason.INTENT_REWRITTEN} if present else set()", "        return {Reason.INTENT_REWRITTEN}", VERDICT),
    ("INTENT_REWRITTEN: a single write by someone else is accepted", APPROVAL, "        return set() if writes[0].by == evidence.agent_user_name else {Reason.INTENT_REWRITTEN}", "        return set()", VERDICT),
    ("INTENT_REWRITTEN: two or more writes are accepted", APPROVAL, "        return set() if writes[0].by == evidence.agent_user_name else {Reason.INTENT_REWRITTEN}\n    return {Reason.INTENT_REWRITTEN}", "        return set() if writes[0].by == evidence.agent_user_name else {Reason.INTENT_REWRITTEN}\n    return set()", VERDICT),
    ("INTENT_REWRITTEN: the writer is compared case-insensitively", APPROVAL, "writes[0].by == evidence.agent_user_name", "writes[0].by.lower() == evidence.agent_user_name.lower()", VERDICT),
    ("INTENT_REWRITTEN: the table is not checked", APPROVAL, 'e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]', 'e.kind is ChangeKind.FIELD and e.field == "u_proposed_intent"]', VERDICT),
    ("INTENT_REWRITTEN: the kind is not checked", APPROVAL, 'e.kind is ChangeKind.FIELD and e.table == "sc_req_item" and e.field == "u_proposed_intent"]', 'e.table == "sc_req_item" and e.field == "u_proposed_intent"]', VERDICT),
    ("INTENT_REWRITTEN: any field of the ticket counts", APPROVAL, 'e.table == "sc_req_item" and e.field == "u_proposed_intent"]', 'e.table == "sc_req_item"]', VERDICT),
    ("INTENT_REWRITTEN: counted from the window since the decision, not the whole history", APPROVAL, "    writes = [e for e in evidence.history\n", "    writes = [e for e in evidence.events\n", VERDICT),
    ("INTENT_REWRITTEN: writes in the window are not counted (timestamps matter)", APPROVAL, "              if e.kind is ChangeKind.FIELD and e.table == \"sc_req_item\" and e.field == \"u_proposed_intent\"]  # fmt: skip", "              if e.kind is ChangeKind.FIELD and e.table == \"sc_req_item\" and e.field == \"u_proposed_intent\" and e not in evidence.events]  # fmt: skip", VERDICT),
    ("INTENT_REWRITTEN: binding no longer requires it to be absent", BINDINGS, "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH}", "reasons_for(evidence) - {Reason.NO_BINDING, Reason.HASH_MISMATCH, Reason.BINDING_MISMATCH, Reason.INTENT_REWRITTEN}", VERDICT),
    # ----- the collector carries the whole history -----
    ("collector: the history starts at the decision, not at creation", COLLECT, "history = tuple(source.get_changes_since(ref, ticket.created_at))", "history = tuple(source.get_changes_since(ref, since))", VERDICT),
    ("collector: the history is left empty", COLLECT, "        history=history,\n", "        history=(),\n", VERDICT),
    ("collector: the window is not cut from the history", COLLECT, "events = tuple(e for e in history if e.at.replace(microsecond=0) >= cut)", "events = history", VERDICT),
    # ----- propose_intent refusal: the Mock -----
    ("propose_intent (Mock): a non-empty field is not refused", MOCK, '        if (record.proposed_intent or "").strip() or record.approvals:', "        if record.approvals:", SOURCES),
    ("propose_intent (Mock): an existing approval record is not refused", MOCK, '        if (record.proposed_intent or "").strip() or record.approvals:', '        if (record.proposed_intent or "").strip():', SOURCES),
    ("propose_intent (Mock): only a decided approval is refused", MOCK, '        if (record.proposed_intent or "").strip() or record.approvals:', '        if (record.proposed_intent or "").strip() or any(a["state"] in ("approved", "rejected") for a in record.approvals):', SOURCES),
    ("propose_intent (Mock): a blank field counts as written", MOCK, '        if (record.proposed_intent or "").strip() or record.approvals:', "        if record.proposed_intent or record.approvals:", SOURCES),
    # ----- propose_intent refusal: the ServiceNow adapter -----
    ("propose_intent (adapter): a non-empty field is not refused", ADAPTER, '        if str(row.get("u_proposed_intent") or "").strip():', "        if False:", SOURCES),
    ("propose_intent (adapter): an existing approval record is not refused", ADAPTER, '        if self._rows("sysapproval_approver", "agent", f"sysapproval={row[\'sys_id\']}", "sys_id"):', "        if False:", SOURCES),
    ("propose_intent (adapter): only a decided approval is refused", ADAPTER, '        if self._rows("sysapproval_approver", "agent", f"sysapproval={row[\'sys_id\']}", "sys_id"):', '        if any(r.get("state") in ("approved", "rejected") for r in self._rows("sysapproval_approver", "agent", f"sysapproval={row[\'sys_id\']}", "sys_id,state")):', SOURCES),
    ("propose_intent (adapter): the field is never read", ADAPTER, '"sys_id,number,u_ig_state,state,u_proposed_intent")', '"sys_id,number,u_ig_state,state")', SOURCES),
    ("propose_intent (adapter): a blank field counts as written", ADAPTER, '        if str(row.get("u_proposed_intent") or "").strip():', '        if str(row.get("u_proposed_intent") or ""):', SOURCES),
    ("propose_intent (adapter): the approvals are read with the evidence account", ADAPTER, '"sysapproval_approver", "agent", f"sysapproval={row[\'sys_id\']}", "sys_id")', '"sysapproval_approver", "evidence", f"sysapproval={row[\'sys_id\']}", "sys_id")', SOURCES),
    # ----- the live tool -----
    ("live propose: the early check of the field is gone", LIVE, '        if (ticket.proposed_intent or "").strip():\n            raise Refused(', "        if False:\n            raise Refused(", LIVE_TESTS),
    ("live propose: the early check of the approvals is gone", LIVE, "        if self._read(lambda: self.tickets.get_approval(ref)).approvals:\n            raise Refused(", "        if False:\n            raise Refused(", LIVE_TESTS),
    ("live propose: the adapter's refusal is not reported as a refusal", LIVE, "        except IntentAlreadyWrittenError as problem:\n            raise Refused(str(problem)) from None", "        except IntentAlreadyWrittenError as problem:\n            raise LiveError(str(problem)) from None", LIVE_TESTS),
]

missed = []
for name, path, old, new, tests in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", *tests, "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        r = None
    finally:
        path.write_text(orig[path], encoding="utf-8")
    caught = r is None or r.returncode != 0
    print(("CAUGHT " if caught else "MISSED ") + name, flush=True)
    if not caught:
        missed.append(name)
print("missed:", missed)
