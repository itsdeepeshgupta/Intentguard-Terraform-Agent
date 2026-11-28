import pathlib
import subprocess
import sys

A = pathlib.Path("intentguard/ticket_source/servicenow.py")
MOCK = pathlib.Path("intentguard/ticket_source/mock.py")
TEXT = pathlib.Path("intentguard/ticket_source/intent_text.py")
LIVE = pathlib.Path("servicenow/live.py")
orig = {p: p.read_text(encoding="utf-8") for p in (A, MOCK, TEXT, LIVE)}

NOTE_DRY = '        if not self.apply:\n            self.say("\\nDRY RUN: nothing was written. Add --apply to post the note.")\n            return'
M = [
    # ----- propose_intent -----
    ("propose_intent: drop the decided-approval refusal", A, "        self._refuse_if_decided(ref.sys_id)\n        body = {\"u_proposed_intent\": text}", "        body = {\"u_proposed_intent\": text}"),
    ("propose_intent: a rejected approval no longer counts as decided", TEXT, 'DECIDED_STATES = frozenset({"approved", "rejected"})', 'DECIDED_STATES = frozenset({"approved"})'),
    ("propose_intent: unrecognised approval state accepted", A, '            if state not in OPEN_STATES:\n                raise TicketSourceError("an approval record has an unrecognised state")', "            pass"),
    ("propose_intent: drop the read-back", A, '        self._patch(ref.sys_id, body, allowed=INTENT_FIELD)\n        self._verify(ref.sys_id, body)', '        self._patch(ref.sys_id, body, allowed=INTENT_FIELD)'),
    ("propose_intent: any allowed set accepted by the write function", A, 'if allowed not in (AGENT_WRITE_FIELDS, INTENT_FIELD) or not body or not set(body) <= allowed:', 'if not body or not set(body) <= allowed:'),
    ("propose_intent: the agent-field write path may now write the intent", A, 'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes"})', 'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent"})'),
    ("propose_intent: an intent for another ticket is accepted", TEXT, '    if intent.ticket != ref.sys_id:\n        raise ValueError("the intent names a different ticket")\n', ""),
    ("propose_intent: a non-Intent is accepted", TEXT, '    if not isinstance(intent, Intent):\n        raise ValueError("intent must be an Intent (build it with the schema, not by hand)")\n', ""),
    ("propose_intent: the length of the field is not checked", TEXT, '    if len(text) > MAX_INTENT_FIELD:', '    if False:'),
    ("propose_intent: decision read with the evidence account", A, '"sysapproval_approver", "agent", f"sysapproval={sys_id}"', '"sysapproval_approver", "evidence", f"sysapproval={sys_id}"'),
    ("propose_intent: written with the evidence account", A, "auth=self._agent, json=body)", "auth=self._evidence, json=body)"),
    ("propose_intent: the Mock forgets the decided-approval refusal", MOCK, '        if any(a["state"] in DECIDED_STATES for a in record.approvals):\n            raise ApprovalAlreadyDecidedError("the ticket already has a decided approval")\n', ""),
    ("propose_intent: the live tool writes the intent itself instead of using the adapter", LIVE,
     "            self.tickets.propose_intent(ref, intent)  # agent account, u_proposed_intent only, with read-back",
     '            self.write("PATCH", "sc_req_item", ref.sys_id, agent, "write u_proposed_intent", {"u_proposed_intent": text})'),
    # ----- note -----
    ("note: the text includes ticket text", LIVE, "        text = live_check_text(_utcnow())\n        self.say(f\"{number}: work note", "        text = live_check_text(_utcnow()) + ' ' + ticket.untrusted_text.short_description\n        self.say(f\"{number}: work note"),
    ("note: the fixed wording changes", LIVE, 'return f"IntentGuard live check {moment', 'return f"free text {moment'),
    ("note: posted as a customer-visible comment", LIVE, "            self.tickets.add_work_note(ref, text)\n        except TicketSourceError as problem:\n            raise LiveError(f\"adapter: {problem}\") from None\n        self.say(\"\\nposted", "            self.tickets._patch(ref.sys_id, {\"comments\": text})\n        except TicketSourceError as problem:\n            raise LiveError(f\"adapter: {problem}\") from None\n        self.say(\"\\nposted"),
    ("note: writes during a dry run", LIVE, NOTE_DRY, "        if False:\n            return"),
    ("note: skips the ownership check", LIVE, "        self.vet_ticket(ticket)\n        text = live_check_text", "        self.vetted.add(ref.sys_id)\n        text = live_check_text"),
    ("note: accepts text from the command line", LIVE,
     'command("note", "post a fixed IntentGuard work note as the agent (the text is not an input)", number=True)',
     'command("note", "post a fixed IntentGuard work note as the agent (the text is not an input)", number=True).add_argument("--text")'),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A   ", name, flush=True)
        missed.append(name)
        continue
    path.write_text(orig[path].replace(old, new, 1), encoding="utf-8")
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests/unit/test_servicenow_writes.py", "tests/unit/test_live.py", "tests/contract", "-q", "-x", "-p", "no:cacheprovider"],
                           capture_output=True, text=True)
    finally:
        path.write_text(orig[path], encoding="utf-8")
    print(("CAUGHT " if r.returncode else "MISSED ") + name, flush=True)
    if not r.returncode:
        missed.append(name)
print("missed:", missed)
