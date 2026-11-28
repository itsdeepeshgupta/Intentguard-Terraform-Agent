# Mutation scripts

These are throw-away scripts. Each one breaks a source file in one specific way (a "mutation": for example, removing
a check or widening a rule), runs the tests that should notice, and puts the file back. A mutation that makes a test
fail is reported as CAUGHT; one that no test notices is reported as MISSED. A MISSED mutation means a test is too
weak and should be strengthened.

- The 19 original files (13 scripts and 6 `.out` files) were copied unchanged from the old scratch folder on
  2026-11-28. The `.out` files are the results printed when the scripts last ran. Three scripts were written on
  2026-11-28, after the copy: `mutate_gap1_variable.py`, `mutate_gap2_rejected_bind.py` and
  `mutate_gap3_state_audit_row.py`. A fourth, `mutate_schema_check.py` (the shared binding-store schema check; it targets the same check as the stale
  "schema is not checked" mutation of `mutate_5a.py`), was written later the same day.
- Each script matches exact source text. If a source file has changed since the script was written, the mutation
  prints N/A (text not found) instead of running.
- Run them only from the `intentguard/` folder: the paths inside are relative to it. Example:
  `.venv\Scripts\python tools\mutation\mutate_5c.py`
- Run one at a time, and do not edit the source files while a script runs. Afterwards check that the working tree is
  clean (`git diff --exit-code`).
- Nothing here is collected by pytest (the scripts are not named `test_*.py`, and `pyproject.toml` limits test
  collection to `tests/`).

## Known stale mutations (N/A, not failures)

Nine mutations print N/A because the source text they replace no longer exists. The code they targeted was refactored
in Sessions 5a to 5c. A stale mutation says nothing about the current code: it did not run.

| Script | Mutation | Why it is stale |
|---|---|---|
| `mutate_4c.py` | write path reads ticket text | the field list in `_ritm_for_write` changed in 5b (it now includes `u_proposed_intent`) |
| `mutate_5a.py` | the schema is not checked | `_check_schema` moved into the shared `_Reader` base class in 5c |
| `mutate_live.py` | propose allowed after approval | the early check was replaced by the write-once rule in 5b |
| `mutate_pa.py` | approver of record accepts several records | refactored into `approver_of_records` in 5a |
| `mutate_pn.py` | propose_intent: drop the decided-approval refusal | the "refuse once decided" rule was replaced by the write-once rule in 5b |
| `mutate_pn.py` | propose_intent: a rejected approval no longer counts as decided | same |
| `mutate_pn.py` | propose_intent: unrecognised approval state accepted | same |
| `mutate_pn.py` | propose_intent: decision read with the evidence account | same |
| `mutate_pn.py` | propose_intent: the Mock forgets the decided-approval refusal | same |
