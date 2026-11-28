import pathlib
import subprocess
import sys

target = pathlib.Path("intentguard/ticket_source/servicenow.py")
original = target.read_text(encoding="utf-8")

MUTATIONS = {
    "evidence tables read with the agent account": (
        "auth = self._agent if account == \"agent\" else self._evidence",
        "auth = self._agent",
    ),
    "same second no longer counts as after": (
        "if _second(at) >= floor:", "if _second(at) > floor:"),
    "decision audit row counted as a change": (
        "if r[\"sys_id\"] not in decision_rows:", "if True:"),
    "free text left in variables": (
        "structured = {v.name: v.value for v in variables if not self._is_free_text(v)}",
        "structured = {v.name: v.value for v in variables}"),
    "404 on evidence tables treated as empty": (
        "                raise TransportError(f\"{account} account, table {table}: {problem}\") from None",
        "                if problem.kind == \"not_found\":\n                    return []\n                raise TransportError(f\"{account} account, table {table}: {problem}\") from None"),
    "cookies kept between accounts": (
        "        self._client.cookies.clear()\n", ""),
    "decision time taken from the first audit row instead of the latest": (
        "for audit in sorted(rows, key=lambda r: (r[\"sys_created_on\"], r[\"sys_id\"])):",
        "for audit in sorted(rows, key=lambda r: (r[\"sys_created_on\"], r[\"sys_id\"]), reverse=True):"),
    "parent request ignored": (
        "tables = {ritm_id: \"sc_req_item\", request_id: \"sc_request\"}",
        "tables = {ritm_id: \"sc_req_item\"}"),
    "attachment deletions not matched to the ticket": (
        "if match and match.group(1) in tables:", "if match:"),
    "paging cut off silently": (
        "        if limit is None and len(rows) > PAGE_SIZE * MAX_PAGES:\n            raise TicketSourceError(f\"too many rows in {table} for one ticket (more than {PAGE_SIZE * MAX_PAGES})\")\n",
        "        rows = rows[:PAGE_SIZE * MAX_PAGES]\n"),
    "unknown approval state accepted as requested": (
        "            if state is None:\n                raise TicketSourceError(\"an approval record has an unrecognised state\")  # fail closed",
        "            if state is None:\n                state = ApprovalState.REQUESTED"),
}

missed = []
for name, (old, new) in MUTATIONS.items():
    if old not in original:
        print(f"!! mutation not applicable: {name}")
        missed.append(name)
        continue
    target.write_text(original.replace(old, new, 1), encoding="utf-8")
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/unit/test_servicenow_tickets.py", "tests/contract", "-q", "-x", "-p", "no:cacheprovider"],
            capture_output=True, text=True,
        )
    finally:
        target.write_text(original, encoding="utf-8")
    caught = result.returncode != 0
    print(("CAUGHT  " if caught else "MISSED  ") + name)
    if not caught:
        missed.append(name)
print("restored; missed:", missed)
