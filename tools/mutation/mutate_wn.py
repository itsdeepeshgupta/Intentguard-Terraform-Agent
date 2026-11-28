import pathlib
import subprocess
import sys

PA = pathlib.Path("intentguard/verifier/post_approval.py")
LIVE = pathlib.Path("servicenow/live.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
FAKE = pathlib.Path("tests/unit/fake_live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (PA, LIVE, MOCK, FAKE)}

OWNED = '    return event.kind is ChangeKind.FIELD and (event.table, event.field or "") in AGENT_OWNED_FIELDS'
M = [
    ("drop the actor condition (anyone's agent-owned field is excluded)", PA, "    if event.by != agent_user_name:\n        return False\n", ""),
    ("drop the table condition (the field name alone is enough)", PA, OWNED, '    return event.kind is ChangeKind.FIELD and (event.field or "") in {f for _, f in AGENT_OWNED_FIELDS}'),
    ("allow any field on the agent", PA, OWNED, "    return event.kind is ChangeKind.FIELD"),
    ("drop the kind condition (any kind with an agent-owned field name)", PA, OWNED, '    return (event.table, event.field or "") in AGENT_OWNED_FIELDS'),
    ("the new exclusion removed again", PA, '    ("sc_req_item", "work_notes"),  # the audit row that accompanies the agent\'s work-note journal entry\n', ""),
    ("the exclusion widened to the intent", PA, '    ("sc_req_item", "work_notes"),  #', '    ("sc_req_item", "u_proposed_intent"),\n    ("sc_req_item", "work_notes"),  #'),
    ("the agent matched case-insensitively", PA, "    if event.by != agent_user_name:", "    if event.by.lower() != agent_user_name.lower():"),
    ("the agent's journal entry no longer excluded", PA, "        return event.table == AGENT_WORK_NOTE_TABLE", "        return False"),
    ("a work note by anyone is excluded as a journal entry", PA, "    if event.by != agent_user_name:\n        return False\n    if event.kind is ChangeKind.WORK_NOTE:", "    if event.kind is ChangeKind.WORK_NOTE:\n        return True\n    if event.by != agent_user_name:\n        return False\n    if event.kind is ChangeKind.WORK_NOTE:"),
    ("the allow-list grew by work_notes for system", PA, '    AllowedBookkeeping("sc_req_item", "approval_set", ActorKind.SYSTEM),\n', '    AllowedBookkeeping("sc_req_item", "approval_set", ActorKind.SYSTEM),\n    AllowedBookkeeping("sc_req_item", "work_notes", ActorKind.SYSTEM),\n'),
    ("the Mock forgets the audit event of a work note", MOCK, "        self._add_event(record, ChangeKind.FIELD, \"sc_req_item\", record.ticket[\"sys_id\"], \"work_notes\",\n                        now, self.agent_user)  # fmt: skip", "        pass"),
    ("the fake forgets the audit row of a work note", FAKE, 'audited = [name for name in body if table == "sc_req_item" and name in AUDITED_RITM_FIELDS]', 'audited = [name for name in body if table == "sc_req_item" and name in AUDITED_RITM_FIELDS and name != "work_notes"]'),
    ("smoke: a rejection is treated as no decision", LIVE, "        rejected = [r for r in evidence.approvals if r.state is ApprovalState.REJECTED]", "        rejected = []"),
    ("smoke: the rejected message is the old wording", LIVE, "so a PR for this ticket must be blocked; the post-approval rules do not apply.\"\n            if r.decided_at else", "so a PR for this ticket must be blocked; the post-approval rules do not apply. no decided approval yet\"\n            if r.decided_at else"),
    ("smoke: the rejected message leaves out the approver", LIVE, "UTC by {r.approver.user_name}: there is no valid approval", "UTC by someone: there is no valid approval"),
    ("smoke: only the first rejected record is reported", LIVE, "            for r in rejected\n        ]", "            for r in rejected[:1]\n        ]"),
    ("smoke: the blocking section still counts events after a rejection", LIVE, "        if rejected:\n            for line in self._rejected_lines(rejected):\n                self.say(f\"  {line}\")\n            return\n        if not decided_times:", "        if not decided_times and not rejected:"),
    ("smoke: an approved record next to a rejected one wins", LIVE, "            if rejected:  # a rejection is a decision", "            if rejected and not decided_times:  # a rejection is a decision"),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_post_approval.py", "tests/unit/test_live.py", "tests/unit/test_mock_tickets.py",
                            "tests/unit/test_servicenow_writes.py", "tests/contract", "-q", "-x", "-p", "no:cacheprovider"], capture_output=True, text=True)
    finally:
        path.write_text(orig[path], encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name, flush=True)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
