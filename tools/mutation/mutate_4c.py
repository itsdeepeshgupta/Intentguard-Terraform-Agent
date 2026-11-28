import pathlib
import subprocess
import sys

ADAPTER = pathlib.Path("intentguard/ticket_source/servicenow.py")
LIVE = pathlib.Path("servicenow/live.py")
orig = {ADAPTER: ADAPTER.read_text(encoding="utf-8"), LIVE: LIVE.read_text(encoding="utf-8")}

M = [
    ("drop the read-back after set_state", ADAPTER,
     "        self._patch(ref.sys_id, body)\n        self._verify(ref.sys_id, body)\n\n    def write_intent_hash", "        self._patch(ref.sys_id, body)\n\n    def write_intent_hash"),
    ("drop the read-back after the hash write", ADAPTER,
     '        body = {"u_intent_hash": intent_hash}\n        self._patch(ref.sys_id, body)\n        self._verify(ref.sys_id, body)', '        body = {"u_intent_hash": intent_hash}\n        self._patch(ref.sys_id, body)'),
    ("drop the read-back after the work note", ADAPTER,
     "        if after.count(wanted) <= before.count(wanted):", "        if False:"),
    ("read-back never compares", ADAPTER,
     'if str(rows[0].get(name, "")) != value:', "if False:"),
    ("drop the transition check", ADAPTER,
     '        if not can_transition(current, state):\n            raise InvalidTransitionError("transition not allowed")', "        pass"),
    ("write with the evidence account", ADAPTER,
     "auth=self._agent, json=body)", "auth=self._evidence, json=body)"),
    ("allow-list widened to the intent", ADAPTER,
     'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes"})', 'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent"})'),
    ("allow-list widened to comments and the note sent as a comment", ADAPTER,
     'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes"})', 'AGENT_WRITE_FIELDS = frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "comments"})'),
    ("work note written as a customer-visible comment", ADAPTER,
     '        self._patch(ref.sys_id, {"work_notes": text})', '        self._patch(ref.sys_id, {"comments": text})'),
    ("record gate not called", ADAPTER,
     "        if self._write_gate is not None:\n            self._write_gate(WRITE_TABLE, sys_id, dict(body))\n", ""),
    ("write path reads ticket text", ADAPTER,
     'f"sys_id={ref.sys_id}", "sys_id,number,u_ig_state,state")', 'f"sys_id={ref.sys_id}", "sys_id,number,u_ig_state,state,short_description")'),
    ("state field not written", ADAPTER,
     'body = {"u_ig_state": state.value, "state": str(int(ritm_state_for(state, rejected=rejected)))}', 'body = {"u_ig_state": state.value}'),
    ("hash not validated", ADAPTER,
     "        if not isinstance(intent_hash, str) or not re.fullmatch(INTENT_HASH_PATTERN, intent_hash):\n            raise ValueError(\"intent hash must be 64 lowercase hex characters\")\n", ""),
    ("widen the transport guard to comments", LIVE,
     '"sc_req_item": frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent", "short_description"}),',
     '"sc_req_item": frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent", "short_description", "comments"}),'),
    ("widen the transport guard to the assignment group", LIVE,
     '"sc_req_item": frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent", "short_description"}),',
     '"sc_req_item": frozenset({"u_ig_state", "state", "u_intent_hash", "work_notes", "u_proposed_intent", "short_description", "assignment_group"}),'),
    ("record gate in the live tool disabled", LIVE,
     '        if table != "sc_req_item" or sys_id not in self.vetted:\n            raise Refused("internal: refusing to write to a record not vetted as created by this tool")\n\n', "        return\n\n"),
    ("set-state skips the ownership check", LIVE,
     "        ticket = self._read(lambda: self.tickets.get_ticket(ref))\n        self.vet_ticket(ticket)\n        current = ticket.ig_state", "        ticket = self._read(lambda: self.tickets.get_ticket(ref))\n        self.vetted.add(ref.sys_id)\n        current = ticket.ig_state"),
    ("set-state writes during a dry run", LIVE,
     '        if not self.apply:\n            self.say("\\nDRY RUN: nothing was written. Add --apply to write both fields as the agent account.")\n            return', "        if False:\n            return"),
    ("set-state skips its own transition check", LIVE,
     "        if not can_transition(current, state):\n            raise Refused(", "        if False:\n            raise Refused("),
]

missed = []
for name, path, old, new in M:
    if old not in orig[path]:
        print("N/A  ", name)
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
