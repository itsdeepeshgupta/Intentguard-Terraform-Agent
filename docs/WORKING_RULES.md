# Working rules

1. **Commit gate.** Run pytest with no pipe and nothing after it (no tail, grep or tee). Commit only if pytest's own exit code is 0. PowerShell form: `.venv\Scripts\python -m pytest -q; if ($LASTEXITCODE -eq 0) { git commit ... } else { "tests failed, not committing" }`
2. **Verifier isolation.** Nothing under `intentguard/verifier/` may import `Ticket` or `UntrustedText` or read ticket free text. This is enforced by `tests/unit/test_verifier_isolation.py`.
3. **Mutation checks.** Every new rule gets a deliberate-bug check: break the code the way the rule forbids, and a test must fail (CAUGHT). A MISSED mutation means the test is too weak: strengthen the test, not the mutation. The scripts live in `tools/mutation/`.
4. **Claims discipline.** In code comments, documents and thesis text, state only what was tested. Label every claim "tested on fakes only", "observed on this instance (dev490885 PDI)" or "not yet run live". Never call the automation itself novel; cite prior art; use "to the best of our knowledge".
5. **Accounts.** All ServiceNow writes use the agent account only. Reads use the agent account, except `sys_journal_field`, `sys_attachment`, `sys_audit` and `sys_audit_delete`, which use the evidence account. The admin account is used only to mark test tickets and to clean them up.
6. **Live-tool writes.** They are dry-run by default, need `--apply`, and touch only tickets whose short description starts with `[IG-TEST]`.
7. **Secrets.** Never print, paste or commit passwords, keys or `.env` values.
8. **The parent CLAUDE.md.** It names old folders and must not be copied into `intentguard/`. This file, `docs/WORKING_RULES.md`, is the in-repo record of these rules.
