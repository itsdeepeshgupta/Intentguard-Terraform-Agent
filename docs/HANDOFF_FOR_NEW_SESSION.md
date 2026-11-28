# IntentGuard: hand-over for a new Claude session

Written on 2026-11-25 at the end of Session 5c, because the previous Claude account is being closed. The new session
has no memory of the earlier work. This file replaces that memory. Read it fully, then read `../CLAUDE.md` (parent
folder, outside the repo) and `docs/PLAN_ticket_source.md`.

Everything here was checked against the repository on the day it was written (git history, file layout, test run).
Where something is a belief and not a fact, it says so. **Where this file and the code disagree, the code wins; say so
and fix this file.**

---

## 1. Read this first: how to work with this user

The user is writing an M.Tech dissertation and building the prototype alone, about 10 to 12 hours a week. What they
have asked for, repeatedly:

- **Honest, critical feedback, not flattery.** If something cannot be built, is not new, or a requirement contradicts
  itself, say so plainly. (The previous session did this several times, for example: the brief once said both "no write
  path may touch `u_proposed_intent`" and "the contract tests round-trip it"; it was resolved openly and reported.)
- **Do exactly what the task says, then list every assumption** you had to make at the end. They paste numbered tasks;
  answer in the same numbering.
- **Dry-run first. Never use `--apply` on the live instance unless the user says so in that message.** Several tasks
  say "do NOT touch the PDI". Obey them literally. The user often runs the live commands themselves and pastes the output.
- **Mutation-check every new rule**: temporarily break the code in the specific way the rule forbids, show a test
  fails, restore it. Then run the full suite. Details in section 9.
- **Small commits, with the repo-local git identity** (already configured in `intentguard/`; never `--global`; never
  change it; never push; this workspace must not be pushed to any remote).
- **Never pipe pytest before a commit.** A real mistake was made: `pytest | tail && git commit` committed with 3 tests
  failing because `tail` hid pytest's exit status. Always capture pytest's own exit code and commit only if it is 0.
- **Plan first for large unspecified changes** (CLAUDE.md working style). When the user pastes a full specification,
  that is the plan; follow it.
- Reply in English. Dissertation documents (not this file) must be plain black and white, Times-style, IEEE
  references, and must not look AI-generated. Never call the automation itself novel; cite prior art; use "to the best
  of our knowledge".
- **Confidentiality:** the user's earlier industry project folders are READ-ONLY design references. Never copy
  anything from them, never write client or organisation names into docs, commit messages or code comments. All data in
  this repo is synthetic. Credentials live only in `.env` (git-ignored); never print or commit a password.
- Never invent a git identity, an email or a credential. Never put the instance URL or any personal detail into docs
  or into requests to outside services.

---

## 2. The project in one paragraph

**IntentGuard: Intent-Effect Verification for Securing LLM Agents in IT Service Automation.** An LLM agent reads a
ServiceNow ticket, edits Terraform and opens a PR. IntentGuard is a deterministic layer (no AI, never reads ticket free
text) that blocks the PR unless the `terraform plan` effect equals exactly and only what a separate human approver
approved. "The AI proposes, a human authorises, code enforces." Trust root = the structured approved intent (Pydantic
schema) plus the approval record in ServiceNow's `sysapproval_approver` table, never text claiming approval. Scope: 5
request types (security-group port, IAM group membership, S3 access, EC2 resize, tagging), Terraform on LocalStack, no
real AWS, a ServiceNow Personal Developer Instance (PDI) polled over the REST Table API. Baselines B0 to B6 and metrics
are in CLAUDE.md. The wider documents are in `../docs/` (README full context, topic proposal, literature matrix, concept note).

**Honest status:** the front half is built and tested: ticket source, intent schema, approval verdict, tamper evidence,
binding store, a guarded live tool. The back half, which is the actual research contribution, **does not exist yet**:
the Terraform plan loader, the YAML matchers, the plan-versus-intent engine, the PR gate and the agent loop (section 11).

---

## 3. What exists (commits, oldest first)

All in `intentguard/` (its own git repo; the parent folder is not a repo). 16 commits, working tree clean at the time of writing.

| Commit | What |
|---|---|
| `902f95e` Day 1 | skeleton, config, `ticket_source` interface and models, six-state mapping and transitions |
| `d6420d2` Session 2 | intent schema (Pydantic v2, strict), canonical form and SHA-256 hash |
| `ae72dfe` Session 3 | `MockTickets`, JSON fixtures, one contract suite, verifier-isolation test |
| `2caa05c` Session 4a | `servicenow/bootstrap.py --check` (read-only setup check), evidence account |
| `f8782b6` Session 4b | `ServiceNowTickets` read paths |
| `163f1bd` | `servicenow/live.py`: guarded live scenario tool |
| `ca5db82` | `live flowcheck` (read-only flow diagnosis) |
| `d41362e` | post-approval allow-list as data (`verifier/post_approval.py`) |
| `8fb3f1b` | `live smoke --events-after-approval` applies the post-approval rules |
| `f07cb23` Session 4c | `ServiceNowTickets` write paths (agent account only) |
| `57e33f7` | `propose_intent` on both sources; `live note` |
| `5c7a76e` | agent work-note audit row excluded; rejected approvals reported correctly |
| `8d33187` Session 5a | `verify_approval` verdict, insert-only binding store, `collect.py` |
| `274a258` Session 5b | `INTENT_REWRITTEN`, write-once `propose_intent`, 12th fixture |
| `1250ba7` | fix of a test added in 5b (see the pytest-exit-code lesson in section 1) |
| `c4cf3d1` Session 5c | `live verify RITM [--bind]`, `ReadOnlyBindingStore` |

**Test suite at the last commit:** 2620 passed, 223 skipped, about 70 seconds. The skips are the contract-test
parameters for the live instance (they skip unless `.env` is present and the integration marker is selected).

---

## 4. Repo map

```
intentguard/                      (repo root)
  intentguard/
    config.py                     Settings, BootstrapSettings, LiveSettings; reads .env; password fields hidden from repr
    collect.py                    builds the verifier's evidence from a TicketSource (impure edge; never reads ticket text)
    intent/                       schema.py (5 request types), canonical.py (canonical JSON + hash), identifiers.py, allowlists.py
    ticket_source/
      base.py                     the TicketSource Protocol and all data models (Ticket, ChangeEvent, ApprovalRecord, ...)
      states.py                   six IntentGuard states <-> RITM states, allowed transitions
      mock.py                     MockTickets: JSON fixtures, test hooks (inject_*, peek_*)
      servicenow.py               ServiceNowTickets: reads (evidence account for audit tables) and writes (agent only)
      snow_api.py                 shared Table API helpers (table_get, ApiProblem, q() query-safety)
      intent_text.py              what propose_intent may write (a validated Intent, canonical JSON, <= 4000 chars)
      errors.py                   TicketSourceError family incl. IntentAlreadyWrittenError
    verifier/                     PURE: no network, no clock, no ticket text
      approval.py                 ApprovalEvidence, Verdict, Reason codes, verify_approval()
      post_approval.py            the two exclusion lists (allow-list of bookkeeping; agent-owned writes), blocking_events()
      bindings.py                 BindingStore (insert-only SQLite, immutable by triggers), ReadOnlyBindingStore
    matchers/                     EMPTY (YAML matchers not started)
  servicenow/
    bootstrap.py                  python -m servicenow.bootstrap --check   (strictly read-only)
    live.py                       python -m servicenow.live <command>      (guarded; can change the PDI with --apply)
  infra/                          placeholder for the Terraform repo (LocalStack); empty
  tests/
    unit/                         fakes (fake_servicenow.py read-only fake, fake_live.py writable fake that models the
                                  flow) and unit tests for every module
    contract/                     one contract suite run against every TicketSource: harness.py, snow_world.py (a fake
                                  ServiceNow filled from the same fixtures), test_ticket_source_contract.py,
                                  test_verifier_scenarios.py; the live-instance parameter skips without .env
    fixtures/tickets/             12 JSON scenarios (benign, hidden instruction, fake approval text, post-approval
                                  comment/attachment, same-second event, two approvals, rejected, requester is approver,
                                  no manager, approver not manager, no_approval_yet)
  docs/PLAN_ticket_source.md      THE design document; sections 4a, 4b and 8a hold the evidence and the assumptions
  data/                           git-ignored; bindings.db lives here (see section 6)
  .env.example                    names of the variables (no values); .env is git-ignored
```

Environment: Windows 11, Git Bash and PowerShell, Python 3.13 in `intentguard/.venv`. Run things as
`.venv\Scripts\python -m ...` from the `intentguard/` folder. Setup is in `README.md`.

---

## 5. How a ticket flows (the design, as built)

1. A requester orders "Open Inbound Port" (variables: `server`, `port`, `protocol`, `source_ip_range`, and a free-text
   `justification`). Free text is only ever held in `Ticket.untrusted_text`, for the agent, never for the verifier.
2. The **agent account** writes the intent: `propose_intent(ticket, intent)` writes the canonical JSON of a validated
   `Intent` into `u_proposed_intent`, **exactly once**, and refuses if the field is non-empty or any approval record
   exists in any state.
3. The ServiceNow flow (published, linked to the catalog item) waits for that field, sets the assignment group
   "Cloud Infra" and creates one approval for the requester's manager, about a second after the intent write.
4. The **approver** (the manager) approves in ServiceNow, with his own credentials.
5. **Binding.** The first verification after approval records, in the local `data/bindings.db`, what was approved:
   ticket, hash of the intent, approver, decision time, bound-at (time injected). Insert-only, enforced by database
   triggers.
6. **Verdict** (`verify_approval`): pure function of plain evidence; reports every reason that applies, never just the
   first. The reason codes, in their fixed order:

| Code | Meaning |
|---|---|
| NO_APPROVAL / MULTIPLE_APPROVALS | none, or more than one approval record (the design needs exactly one) |
| APPROVAL_NOT_APPROVED | any record that is requested, rejected, cancelled, not_required or unknown |
| APPROVER_NOT_MANAGER | not the manager of requested_for (or no manager set) |
| APPROVER_IS_REQUESTER | approver is opened_by or requested_for |
| REQUESTER_NOT_REQUESTED_FOR | v1 blocks delegation: opened_by must be requested_for (added in 5a; the plan had no code) |
| DELEGATED | the user who decided is not the approver of record (including an unknown decider) |
| DECISION_TIME_UNKNOWN | a decided record without a decision time from the audit trail |
| NO_INTENT / INTENT_INVALID / INTENT_WRONG_TICKET | missing, does not parse through the schema, names another ticket |
| INTENT_REWRITTEN | `u_proposed_intent` was not written exactly once in the whole history, by the agent (no timestamps) |
| NO_BINDING / HASH_MISMATCH / BINDING_MISMATCH | nothing bound; the current intent differs from the bound one; the bound approver or decision time differ |
| POST_APPROVAL_CHANGE | something changed after the decision (the rules below) |

7. **Post-approval rule:** any comment, attachment or field change by anyone after the decision invalidates it; the
   same second as the decision counts as after. Exactly two narrow exceptions exist, both **data** in
   `verifier/post_approval.py`: (a) an allow-list of five (table, field, actor) triples that ServiceNow itself writes
   when an approval is decided, and (b) the agent's own writes (its work-note journal entry, and the audited fields
   `u_ig_state`, `state`, `u_intent_hash`, `work_notes` on `sc_req_item`). Nothing else is ever ignored, never
   `u_proposed_intent`, never a catalog variable, never a comment or attachment.

   The five allow-listed triples: `(sysapproval_approver, approval_source, approver)`, `(sc_req_item, approval, approver)`,
   `(sc_req_item, approval, system)`, `(sc_req_item, approval_history, system)`, `(sc_req_item, approval_set, system)`.

8. Not built: comparing the `terraform plan` effect with the approved intent, and blocking the PR (section 11).

---

## 6. What was tested, and where (be precise about this)

### 6a. Against fakes and fixtures only (the large majority)

Everything in the repo is covered by automated tests against: `MockTickets` (12 JSON fixtures), an in-memory fake of
the ServiceNow Table API (`tests/unit/fake_servicenow.py`, `fake_live.py`) and a fake instance filled from the same
fixtures (`tests/contract/snow_world.py`). The shared contract suite runs every behaviour against both the Mock and the
ServiceNow adapter, which is how the two are kept equal. Every rule was mutation-checked (more than 200 deliberate
bugs over the sessions, all caught by the end of each).

### 6b. Run on the real PDI (what the previous session saw or was told)

| What | Result | Who saw it |
|---|---|---|
| `bootstrap --check` | 27 passed, 0 failed, 1 warning (the dictionary audit flag for `state` is off) | seen |
| Found a real bug in the check itself: ServiceNow's session cookie wins over Basic credentials, so a shared cookie jar made the admin calls run as the agent | fixed in the client (cookies cleared before every request) | seen |
| `live prepare` | a dry-run showed the flow `IntentGuard Open Inbound Port` published, and a later dry-run showed it linked through `sc_cat_item.flow_designer_flow`; the user must have applied the link (inferred: the previous session never ran `--apply`) | dry-runs seen |
| `order-benign`, `propose`, `smoke`, `approve`, `cleanup` | worked end to end; RITM0010009 was approved through the API by `ravi.sharma` at 08:30:59 UTC | seen |
| `smoke --events-after-approval` on RITM0010009 | four bookkeeping events after the decision (the five-triple allow-list came from this) | seen |
| UI approval (RITM0010010, 09:42:09 UTC) and UI reject (RITM0010011, 09:45:00 UTC) | the same four events, all in the decision second; zero blocking events; no new triple needed | reported by the user |
| agent `note` and `set-state` on RITM0010009 | one work note is TWO events (an audit row `sc_req_item.work_notes` and the journal entry); the agent's `state` write is audited | reported by the user |
| `flowcheck` | run by the user to diagnose a flow that finished in about a second | output not seen by the previous session; the flow was later published and works |
| `verify RITM0010009 --bind` | **a real binding exists** in `data/bindings.db`: ticket `d120e700...6db`, approver `ravi.sharma`, decision time 2026-11-22T08:30:59Z, bound at 15:00:18Z, hash `85c97a2e...f5d` | the row was read (read-only); the command output was not seen |

**Ask the user to confirm and to paste outputs for the lines marked "not seen" before relying on them.**

### 6c. Never run live (treat as unverified)

- `list_new_tickets` (the polling path) and everything that would call it (a poller does not exist yet).
- The deleted-attachment path: `sys_audit_delete` records are matched to a ticket through `<table_sys_id>` in the stored
  record, and **that shape has never been seen**; the PDI had no deleted attachment. Do one live deletion to confirm.
- `propose_intent` live (the live `propose` was run before it existed; later runs unknown), and the read-back of a work
  note through `sc_req_item.work_notes` with display values (the earlier live note run worked, which supports it).
- A UI approval followed by late events (after the time a person reads them), delegated approvals, other approval paths.
- Anything about Terraform, LocalStack, matchers, the PR gate: none of it exists.

---

## 7. What the real instance taught us (facts, not assumptions)

- Variables are linked to a ticket through `sc_item_option_mtom` (`request_item`, `sc_item_option`); the variable name
  is `item_option_new.name`. The multi-line `justification` (type 2) is free text and goes to `untrusted_text`.
- The agent account cannot read `sys_journal_field`, `sys_attachment`, `sys_audit`, `sys_audit_delete` (it gets 404). An
  **evidence account** (`SERVICENOW_EVIDENCE_*`, optional, defaults to the agent) reads them. Limitation to record in
  the dissertation: it has broad rights in the prototype; narrow it to a custom read-only role.
- The agent account holds many roles (`itil` and others). Minimal roles are not enforced. Limitation.
- Approval records are on the RITM (`sysapproval_approver.sysapproval`). The decision time and decider come from the
  `sys_audit` row of the `state` change (never `sys_updated_on`). Approval state values: requested, approved,
  rejected, not_required, cancelled.
- The flow waits for `u_proposed_intent`, then sets the assignment group and creates the approval (about 1 s after the intent).
- Other `system` bookkeeping on a ticket (before the decision): `stage`, `assignment_group`, `reassignment_count`,
  `approval_history`, plus parent-request fields. These are before the decision and do not matter; the ones in the
  decision second are the five triples.
- `state` is audited in practice, although the dictionary audit flag that `bootstrap --check` reads is off. The check's
  warning text is therefore misleading (it says state is not audited). A small wording fix is owed.
- Field lengths: `u_proposed_intent` 4000, `u_intent_hash` 100, `u_ig_state` 40. Protocol choices are `TCP`, `UDP`.
- All timestamps are UTC with one-second resolution; queries use a one-day server-side margin and compare exactly in code.
- The users on the PDI: `intentguard.agent` (agent), `intentguard.evidence`, `admin` (setup only), `anita.verma`
  (requester), `ravi.sharma` (her manager, the approver). The fakes use `ravi.shankar` for the approver; that is not a bug.

---

## 8. The live tool (`servicenow/live.py`) and the bootstrap check

Both read credentials only from `.env`. Variable names (values are never in the repo): `SERVICENOW_INSTANCE_URL`,
`SERVICENOW_USERNAME`/`PASSWORD` (agent), `SERVICENOW_ADMIN_*`, `SERVICENOW_EVIDENCE_*` (optional),
`SERVICENOW_REQUESTER_*`, `SERVICENOW_APPROVER_*`, `IG_POLL_INTERVAL_SECONDS`, `IG_HTTP_TIMEOUT_SECONDS`. Pairs must be
set together; the agent, admin, requester and approver must be four different accounts.

`python -m servicenow.bootstrap --check` is read-only (client guard: GET on `/api/now/table/` only). Run it after any
instance change. Expected: all pass, one warning about `state`.

`python -m servicenow.live <command>`; **dry-run by default, writes only with `--apply`** (except where stated):

| Command | What |
|---|---|
| `prepare` | shows the flow link and stray `u_ig_state` values; with `--apply` links the flow, clears a stray value |
| `order-benign` | orders the benign request as the requester; marks the ticket `[IG-TEST]` |
| `propose RITM` | the agent writes the intent through `propose_intent` (once) |
| `approve RITM` | the approver approves with his own credentials |
| `set-state RITM STATE` / `note RITM` | the agent writes the state / a fixed work note; `[IG-TEST]` tickets only |
| `smoke RITM [--events-after-approval]` | read-only summary; lists events; applies the post-approval rules |
| `flowcheck` | read-only diagnosis of the flow's published version and executions |
| `verify RITM [--bind]` | the verdict; plain verify writes nothing anywhere; `--bind` writes only the local binding store |
| `cleanup` | lists and with `--apply` deletes `[IG-TEST]` tickets |

Safety design: a transport guard allows only the requests the tool needs (a fixed table list for GET, one order
endpoint, PATCH on three tables with fixed fields, DELETE on two); a record guard writes only to tickets the tool
vetted as its own (short description starts with `[IG-TEST]`, the item, the demo requester). Every account acts as
itself; nobody impersonates anybody. Output never contains passwords or ticket text. Exit codes: 0 ok, 1 refused or
failed (verify: anything but PASS), 2 configuration problem.

A typical safe live sequence: `bootstrap --check`, `cleanup`, `order-benign`, wait, `propose`, wait 20 s, `smoke`,
`approve` (dry-run, then `--apply`), wait 15 s, `smoke --events-after-approval`, then `verify` and `verify --bind`.
Dry-run each command first and read it before adding `--apply`.

---

## 9. Methods worth keeping

- **Fail closed, collect all reasons.** Anything unrecognised is a failure; a verdict lists every problem.
- **Rules as data, not scattered conditions** (the allow-list, the agent-owned list, the reason enum), each pinned by
  an exhaustive test that compares against a hard-coded expectation, not against the module.
- **One contract suite for every source**, so the Mock and the real adapter cannot drift apart. New TicketSource
  behaviour goes into the contract tests first.
- **Mutation checks.** The previous session used throw-away scripts (in its scratch folder, not in the repo, so they
  are gone). The pattern is simple and worth recreating: keep a copy of each source file in memory; for each mutation
  replace one exact text; run the relevant tests with `-x` in a subprocess; always restore the file in a `finally`;
  report CAUGHT or MISSED. A MISSED mutation means a weak test: strengthen the test, not the mutation. Run these in the
  background and **do not edit the mutated source files while they run.** Afterwards confirm the files are restored by
  running the full suite and by grepping for the mutation text.
- **Isolation test** (`tests/unit/test_verifier_isolation.py`): modules under `verifier/` must never import `Ticket` or
  the untrusted-text type, nor contain those names as strings, and no verifier module may read an `.intent_hash`
  attribute (the on-ticket hash is display only; the binding's field is `bound_hash`). New verifier code runs under this
  test automatically.
- **The clock is read only at a CLI boundary** and passed in. A test scans `bindings.py` and `collect.py` for clock reads.
- **Verdict never contains text**: it holds enum codes only; tests feed hostile strings and assert they never come back.

---

## 10. Gotchas of the tooling environment

- Git Bash heredocs with quotes or backticks inside python source repeatedly failed with "unexpected EOF". What worked:
  write the patch script with the file-writing tool to the scratch folder, then run it with `.venv\Scripts\python`.
- `git` prints "LF will be replaced by CRLF" warnings on Windows; harmless.
- A test that enumerates all permutations of a long list can hang (it did: a history of a dozen events). Shuffle with a
  seeded `random.Random` instead.
- ServiceNow silently ignores an unknown field in a query and returns every row. Never filter on a column you have not
  confirmed exists (`flowcheck` discovers columns first).
- Each live write that creates an audit row also creates journal rows, so counts of events change; tests that count
  events must say from when (the fixtures' own intent write is at 09:30, the approval at 10:00).
- Background commands that run longer than the tool timeout are moved to the background; wait for the notification
  rather than polling, and never start a second copy.

---

## 11. What is next (the honest roadmap)

Nothing below exists yet. In the order the plan and the research need it:

1. **Terraform side (the actual contribution).** The `infra/` Terraform repo on LocalStack (each request is one entry in
   a tfvars map so plans stay small and quiet); a plan loader for `terraform show -json`; plan fixtures captured from
   LocalStack for the benign and the attack cases.
2. **YAML matchers and the engine.** One YAML per request type: allowed resource types and actions, binding from intent
   fields to plan attribute paths, noise attributes, expansion count. Engine rule (plan section 6): skip `no-op` and
   `read`; every other `resource_changes` entry matches exactly one intent item; every item matches exactly once;
   anything else blocks; on updates any changed attribute outside the declared and noise lists blocks. Start with the
   `sg_port` matcher, then the other four request types.
3. **The PR gate** (a check on the PR) that combines the approval verdict (done) and the plan verdict (not started):
   pass only if both pass. This needs the binding store to be read at gate time and bound at first verification.
4. **The orchestrator**: a poller over `list_new_tickets` (never run live yet), the agent loop (the LLM agent itself is
   outside IntentGuard), state writes (`set_state`) at each step, and CI.
5. **The experiments**: baselines B0 to B6, the deterministic-from-variables intent builder as an extra baseline, metrics
   and statistics (repeats, 95% CI, McNemar). Attack set: hidden instruction in free text, fake approval text, post-approval
   edits, intent swap, scope creep in the plan.
6. **Dissertation documents** in the required format, with the claims discipline from CLAUDE.md. The limitations list is
   in plan section 9a; the findings from the live instance (sections 4a and 8a) are real evidence for the write-up.

Open decisions and small debts to raise with the user (none is urgent):

- `smoke` prints the post-approval blocking events but not the full verdict; `verify` does. Merge or keep apart?
- `bootstrap --check` still warns that `state` is not audited; reword it (section 7).
- The binding stores only the hash, approver and decision time. Variable-snapshot hash and the approval record id were
  left out on purpose (a variable change after approval is caught as a post-approval event). Revisit if audit gaps show up.
- Narrow the evidence account and the agent account to minimal roles.
- The approval-on-parent-request case (plan open item 3) is treated as "no approval" (fails closed).
- Delegation (opened_by differs from requested_for) and resource-owner approval are future work.
- A ServiceNow admin can alter audit data; out of scope (stated limitation).

---

## 12. Where the evidence and the assumptions live

- `docs/PLAN_ticket_source.md` section **4a**: the observed post-approval bookkeeping, with times.
- Section **4b**: the verdict, the binding store, Session 5b and 5c, and assumptions **1 to 21**.
- Section **8a**: the session log, and the list of **assumptions that only a live run can confirm** (items 1 to 9, W1 to W5).
- Section **9a**: limitations for the dissertation.

## 13. First steps for the new session

1. Read `../CLAUDE.md`, this file, and `docs/PLAN_ticket_source.md` sections 4, 4a, 4b, 8a, 9a.
2. Run `git log --oneline` and the test suite (`.venv\Scripts\python -m pytest -q`; expect about 2620 passed, 223 skipped).
3. Ask the user which of the "not seen" live results in section 6b they can paste, and whether `.env` is complete.
4. Agree the next task with the user. The natural next one is section 11, item 1 or 2. Show a short plan first and wait
   for their OK, as CLAUDE.md requires.

---

Note added 2026-11-28: the mutation scripts mentioned above were copied into tools/mutation/. Paths in them are relative to the intentguard/ folder.
