# Mutation scripts

These are throw-away scripts. Each one breaks a source file in one specific way (a "mutation": for example, removing
a check or widening a rule), runs the tests that should notice, and puts the file back. A mutation that makes a test
fail is reported as CAUGHT; one that no test notices is reported as MISSED. A MISSED mutation means a test is too
weak and should be strengthened.

- They were copied unchanged from the old scratch folder on 2026-11-28. The `.out` files are the results printed when
  the scripts last ran.
- Each script matches exact source text. If a source file has changed since the script was written, the mutation
  prints N/A (text not found) instead of running.
- Run them only from the `intentguard/` folder: the paths inside are relative to it. Example:
  `.venv\Scripts\python tools\mutation\mutate_5c.py`
- Run one at a time, and do not edit the source files while a script runs. Afterwards check that the working tree is
  clean (`git diff --exit-code`).
- Nothing here is collected by pytest (the scripts are not named `test_*.py`, and `pyproject.toml` limits test
  collection to `tests/`).
