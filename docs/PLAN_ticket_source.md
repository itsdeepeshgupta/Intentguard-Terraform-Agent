# Plan: ticket_source adapter and approval/tamper evidence

Status: approved by the author with the changes below. Day 1 = session 1 of the schedule.

## 1. Principles

- IntentGuard has no LLM calls and never reads ticket free text. The verifier-facing API therefore carries
  no ticket text: comments, attachments and field changes are returned as metadata only (kind, table, field,
  who, when). No bodies, no old/new values.
- Free text lives in a separate `untrusted_text` namespace on the ticket, for the agent only.
- Catalog variables are **typed and structured, not trusted**. The requester can be the attacker. The only
  trust root is the approved intent, plus the approval record from `sysapproval_approver`.
- Approval is read only from `sysapproval_approver`, never from text.
- Credentials come only from `.env`. Nothing is copied from the earlier project.

## 2. Interface (`ticket_source.base.TicketSource`)

| Method | Returns | Notes |
|---|---|---|
| `list_new_tickets(limit)` | list of `TicketRef` | RITMs of our catalog items, assigned to Cloud Infra, with no `u_ig_state` yet. |
| `get_ticket(ref)` | `Ticket` | Variables are structured, not trusted. Free text is under `untrusted_text`. |
| `get_changes_since(ref, since)` | list of `ChangeEvent` | Journal (comments, work notes), attachments, deleted attachments, audited field and variable changes, approval-record changes. Includes the parent request. Metadata only. |
| `get_approval(ref)` | `ApprovalEvidence` | Approval records, requester, requested_for, requester's manager. |
| `write_proposed_intent(ref, intent_json)` | none | Writes `u_proposed_intent`. |
| `write_intent_hash(ref, hash)` | none | Writes `u_intent_hash`. |
| `add_work_note(ref, text)` | none | Work notes only, never customer-visible comments. |
| `set_state(ref, state)` | none | One of six IntentGuard states. |

States: `proposed`, `approved`, `pr_open`, `verified`, `blocked`, `closed`. The source of truth is the custom
field `u_ig_state`; the RITM `state` is a coarse display mapping:

| IntentGuard state | RITM state |
|---|---|
| proposed, approved, pr_open, verified | Work in Progress (2) |
| blocked | Pending (-5) |
| closed | Closed Complete (3), or Closed Incomplete (4) when the approval was rejected |

The RITM choice values are checked against the PDI by `bootstrap.py --check`.

## 3. Approval and separation of duties

- Exactly one approval record on the RITM, state approved. Zero or more than one: reject.
- v1 blocks any ticket where `opened_by` is not `requested_for` (delegation is **future work**).
- The approver must be the manager of `requested_for` and must differ from both `requested_for` and
  `opened_by`. Resource owner as an alternative approver is **future work** (limitation).
- Decision time comes from the `sys_audit` row for the approval state change, not `sys_updated_on`.
  The user who made the change is also recorded (delegation).

## 4. Changed after approval

Two layers:

1. Snapshot hash, bound at approval: canonical intent, RITM sys_id, snapshot of catalog variables, approval
   sys_id, approver, decision time. Recomputed at verification.
2. Evidence events: `sys_journal_field`, `sys_attachment`, `sys_audit_delete`, `sys_audit` for `sc_req_item`,
   `sc_item_option` and `sysapproval_approver`, on the RITM and the parent request.

Rule: any comment, attachment or field change by anyone after approval invalidates it, including the approver
and the manager and including the parent request. An event in the same second as the decision counts as after.

Exclusions (decided after Session 3, because IntentGuard's own writes would otherwise invalidate its approvals):
1. Ignored, only when written by the agent account: its work notes (the journal entry, kind WORK_NOTE), and
   writes to exactly four fields of `sc_req_item`, `u_ig_state`, `state`, `u_intent_hash` and `work_notes` (the
   audit row that accompanies a work note; one note is two events on the real instance, see section 4a). Never
   ignored: `u_proposed_intent` and every catalog variable. A rewrite of `u_proposed_intent` after approval
   invalidates the approval.
2. The on-ticket `u_intent_hash` is display only and never trusted. The authoritative binding record lives in an
   IntentGuard-side store (SQLite, git-ignored, not on the ServiceNow ticket): canonical intent, hash, approval
   sys_id, approver, decision time, and a hash of the catalog-variable snapshot. The verifier recomputes
   everything from that record. A mismatch with the ticket field blocks.
3. Limitation: a compromised agent account can write those three fields. The binding store, not the ticket,
   is what keeps that from mattering for the hash.

`servicenow/bootstrap.py`:
- Idempotent: ensures what is missing (including the new `u_ig_state` field), never recreates.
- `--check` reports and exits non-zero. It checks the audit flag on `sc_req_item`, `sc_item_option`,
  `sysapproval_approver` and the custom fields, the RITM state choice values, and the agent account roles.
- Auditing is enabled only with an explicit `--enable-audit` flag. `--check` is run first.

Limitation: a ServiceNow admin can alter audit data (out of scope, with an approver who knowingly approves).

## 4a. Post-approval bookkeeping (observed)

Evidence from the live PDI, ticket RITM0010009: approved by ravi.sharma at 08:30:59 UTC through the API
(`servicenow.live approve`), events read 15 s later with `smoke --events-after-approval`. These are all the changes
after the decision:

| Time (UTC) | Table | Field | By |
|---|---|---|---|
| 08:30:59 | sysapproval_approver | approval_source | ravi.sharma |
| 08:31:00 | sc_req_item | approval | ravi.sharma |
| 08:31:00 | sc_req_item | approval_history | system |
| 08:31:00 | sc_req_item | approval_set | system |

Later observations on the same PDI (all read with `smoke --events-after-approval`):

- RITM0010010, approved by clicking in the UI as ravi.sharma: the same four events, all in the decision second itself,
  09:42:09 UTC, and zero blocking events. So a UI approval wrote the same triples as the API approval.
- RITM0010011, REJECTED in the UI as ravi.sharma: the same four bookkeeping events, all in the decision second,
  09:45:00 UTC, as for an approval. No new triple was needed. A rejected approval is a decision but not an approval:
  there is no valid approval, so a PR for that ticket must be blocked and the post-approval rules do not apply
  (`smoke` says so, see below).
- RITM0010009, after the approval: the agent's own writes were also read. A work note written by the agent produced
  TWO events: an audit row (kind FIELD, sc_req_item.work_notes, by the agent account) and the journal entry (kind
  WORK_NOTE). Only the journal entry was excluded, so `smoke` reported "blocking events: 1" for IntentGuard's own
  note. Fixed: `sc_req_item.work_notes` by the agent (kind FIELD) is now on the agent-owned list. Nothing broader:
  the same row by the requester, the approver, `system` or any other account still blocks, and so does the field on
  any other table; the journal-entry rule is unchanged. The fakes now write both events for a work note.
- On RITM0010009 the agent's `state` write appeared in the audit (09:12:34), with `u_ig_state`. `state` IS audited
  in practice, although the dictionary flag that `--check` reads is off for it. Both fields are on the agent-owned
  list, so the result does not depend on it.

Limits of this evidence, stated plainly: it is one API approval, one UI approval and one UI reject, on ONE PDI. It
has not been checked for events that arrive late (after the 15 s, or after the second a person reads them), for a
delegated approval, or for other approval paths. Treat the list below as observed, not as complete.

Decision: the verifier ignores exactly these five (table, field, actor kind) triples, and only for events after the
decision (the same second counts as after). The actor kind is "approver_of_record" (the approver on the approval
record, compared exactly) or "system" (exactly that user name). It is data, in
`intentguard/verifier/post_approval.py` (`POST_APPROVAL_ALLOWLIST`), apart from the agent-owned exclusions
(`AGENT_OWNED_FIELDS`, section 4):

- (sysapproval_approver, approval_source, approver_of_record)
- (sc_req_item, approval, approver_of_record)
- (sc_req_item, approval, system)
- (sc_req_item, approval_history, system)
- (sc_req_item, approval_set, system)

Nothing else is ever ignored by this list: not `u_proposed_intent`, not a catalog variable, not a comment, a work note
or an attachment, and no event of those kinds matches whatever its field is called. A new bookkeeping field seen on
the instance blocks until a person adds it here.

## 4b. The approval verdict and the binding store (Session 5a)

Pure functions over plain evidence; no network, no clock, no file access except the binding store. Fixtures and the
fake Table API only; not run against the PDI.

- `verifier/approval.py`: `ApprovalEvidence` (frozen: ticket identity, requested_for, opened_by, the manager of
  requested_for, the approval records, the change events since the decision, the ticket's FULL change history from
  creation, the current intent text, the stored binding, the agent's user name), `Verdict` (frozen: `passed` and a tuple of `Reason` codes in a fixed order) and
  `verify_approval(evidence)`. It passes only if no reason applies. Every check runs every time and all reasons are
  collected. Nothing in the evidence is ticket free text, and the verdict holds enum codes only. Note: the verifier's
  `ApprovalEvidence` is a different class from `ticket_source.ApprovalEvidence`, which is the source's own answer and
  is what `collect_evidence` reads it from.
- Reason codes: NO_APPROVAL, MULTIPLE_APPROVALS, APPROVAL_NOT_APPROVED (any record that is not approved: requested,
  rejected, cancelled, not_required or a state this version does not know), APPROVER_NOT_MANAGER (not the manager of
  requested_for, or no manager is set), APPROVER_IS_REQUESTER (the approver is opened_by or requested_for),
  REQUESTER_NOT_REQUESTED_FOR (v1 blocks delegation: opened_by must be requested_for), DELEGATED (the user who decided
  is not the approver of record, including an unknown decider), DECISION_TIME_UNKNOWN (a decided record without a
  decision time from the audit trail), NO_INTENT, INTENT_INVALID (does not parse through the Intent schema),
  INTENT_WRONG_TICKET, INTENT_REWRITTEN (see below), NO_BINDING, HASH_MISMATCH (the current intent differs from the
  bound one),
  BINDING_MISMATCH (the bound approver or decision time differ from the current approval) and POST_APPROVAL_CHANGE
  (`blocking_events()` of `verifier/post_approval.py` is not empty).
- `verifier/bindings.py`: `BindingStore`, a SQLite file (`data/bindings.db`, git-ignored), INSERT-ONLY. One row per
  ticket: ticket sys_id, the hash of the approved intent, the approver's user name, the decision time and the time it
  was bound (injected, never the wall clock). Triggers in the database abort every UPDATE and DELETE, and a BEFORE
  INSERT trigger stops a second row for a ticket (INSERT OR REPLACE would delete the old row without firing the
  DELETE trigger). CHECK constraints keep values well formed. Every operation first checks that the table and the
  three triggers are exactly what the module created, and refuses to work otherwise (`BindingStoreTampered`).
  `store.bind(evidence, now)` records a binding only if every check other than NO_BINDING, HASH_MISMATCH and
  BINDING_MISMATCH passes (otherwise `BindingRefused` with the reasons); binding again with the same hash is a no-op,
  with a different hash `BindingConflict`.
- `collect.py` (outside the verifier package): `collect_evidence(source, store, ref, agent_user_name=...)` builds the
  evidence from a TicketSource. It reads the intent text and the stored binding and never touches the ticket's free
  text. The whole change history is read once, from creation; the events since the decision (the earliest known one,
  the current or the bound) are cut out of it.
- The binding window: binding must happen before anything changes. A comment between the decision and the binding
  makes the binding refuse (POST_APPROVAL_CHANGE), so a ticket is bound by the first verification after approval.

**Session 5b: closing the intent-swap gap (INTENT_REWRITTEN).** The hash and the post-approval events leave a hole: if
the intent is swapped between the creation of the approval and the decision, and swapped back (or the swap is simply
what the approver approved), nothing falls after the decision and the hash can match again. Rule: `u_proposed_intent`
may be written exactly once in the ticket's whole history, by the agent account. Any other pattern means the approver
may have approved a different intent. `INTENT_REWRITTEN` is reported when the number of FIELD events on
`sc_req_item.u_proposed_intent` over the whole history is not exactly 1, or the one event is not by the agent. Zero
events with an intent present gives it too (the intent came from somewhere that left no write); zero events and no
intent is only NO_INTENT. No timestamps are involved. It is reported alongside the other reasons, never instead of
them, and `bind` refuses while it applies. `propose_intent` enforces the same rule at write time (above). Every
fixture with an approval carries exactly one agent write of the intent in its history (09:30, after creation and
before the decision), and a twelfth fixture, `no_approval_yet`, models a ticket with no approval record and no
intent. Note: `smoke` still prints only the post-approval blocking events, not the verdict.

**Session 5c: `live verify RITM [--bind]`.** The verdict as a command, for the live tool.

- It builds the evidence through `collect.py` and the existing adapter (reads only, as the agent and the evidence
  account), runs `verify_approval` and prints: `verdict: PASS` or `FAIL` with each reason code, the current intent hash
  (recomputed from the stored intent, never read from the on-ticket field), the approval records (state, approver,
  decision time, decider) and the binding that exists, if any. It never prints ticket text or the intent body.
- Exit code: 0 only when the verdict is PASS; 1 otherwise (a verdict that fails, a refused bind, a refusal, an error);
  2 for a configuration problem. A ticket that is approved but not bound yet therefore exits 1 with NO_BINDING.
- Without `--bind` it writes nothing at all, anywhere. The binding store is opened by `ReadOnlyBindingStore`: the
  database is opened read-only, nothing is created (not the directory, not the file, not the schema) and a missing file
  simply means that nothing is bound. Tests compare the file's hash and modification time before and after.
- With `--bind` it writes ONLY to the local binding store (`data/bindings.db`, or `--bindings-db PATH`), never to
  ServiceNow: the only requests it sends are GETs. The ticket must be one the tool vets as its own ("[IG-TEST]" prefix,
  the item, the demo requester); that check comes BEFORE the store is opened, so an unvetted ticket never creates the
  file. The clock is read in one place, at this command's boundary (`_utcnow()`), and passed to `bind()`; the store
  and the collector never read it (a test scans both). If `bind` refuses (`BindingRefused`) or conflicts, the reasons
  are printed and the exit code is 1. After a successful bind the verdict is run again and printed as "after binding".
- A plain verify of a ticket the tool did not create is allowed, because it only reads; binding is not.
- A changed binding-store schema is an error ("the binding store: ..."), never a verdict.

Assumptions made in 5c:
18. Exit code 1 for any verdict that is not PASS, including the normal "approved but not yet bound" state.
19. `--bind` binds the ticket and also prints the second verdict; if that second verdict is not PASS (something changed
    between the two reads) the exit code is 1 although the binding was recorded.
20. `verify` needs only the agent account (and the evidence account, which defaults to the agent); `--bind` also needs
    the demo requester's name to vet the ticket.
21. The default store path is relative to the working directory (`data/bindings.db`); a different directory means a
    different store. Use `--bindings-db` to be explicit.

Assumptions made in 5a (each is a decision to confirm):
1. `REQUESTER_NOT_REQUESTED_FOR` was added to the list of codes you gave, because the plan's v1 rule ("block any ticket
   where opened_by is not requested_for") had no code.
2. Per-record checks (manager, requester, decider, state) apply to EVERY approval record, so a second approver cannot
   hide behind the first. With two records the verdict has MULTIPLE_APPROVALS plus whatever the records violate.
3. The approver must be the manager of `requested_for`, not of `opened_by`; v1 makes them the same person.
4. DECISION_TIME_UNKNOWN is only reported for decided records (approved or rejected); a pending record naturally has
   no decision time. After a rejection, POST_APPROVAL_CHANGE is not evaluated (a rejection is not an approval).
5. The post-approval window starts at the EARLIEST of the current decision time and the bound one, so re-deciding an
   approval later cannot move changes out of the window.
6. BINDING_MISMATCH and the exactly-one-approver checks are evaluated only when there is exactly one record.
7. HASH_MISMATCH is evaluated only when the current intent parses; otherwise INTENT_INVALID or NO_INTENT already fails.
8. The binding stores only what you listed (no approval record id and no snapshot of the catalog variables): a
   change to a variable after approval is caught as POST_APPROVAL_CHANGE (a VARIABLE event), and an edit of the
   approval record as an APPROVAL event, so a separate variable-snapshot hash is not needed for this verdict. Revisit
   if audit gaps appear (section 9).
9. `bind` refuses first and only then looks for an existing binding, so a rebind with the same hash that also has a
   post-approval change raises `BindingRefused`, not a silent no-op.
10. The store is tamper-resistant against code using the database normally and tamper-evident against a schema change;
    someone who can replace the whole file can replace it. It lives outside the ticket system on purpose.
11. The intent text must be on the ticket before the approval (it is written by `propose_intent`, which writes once and
    refuses once any approval record exists); the fixtures are decided already, so the tests put the intent text on the
    ticket with a hook that models "as it stood before the approval".

Assumptions made in 5b:
12. The first write of the intent is not required to be before the approval record's creation by the verdict (no
    timestamps); the adapter enforces that order at write time, and a ticket whose intent was written by the agent
    after the approval record exists is not flagged by the verdict. Only the count and the writer are checked.
13. `propose_intent` does not look at the history: a ticket whose field was written and then cleared can be written
    once more. The verdict then sees two writes and fails with INTENT_REWRITTEN, so this is safe, not silent.
14. "Non-empty" means non-blank after trimming. A field holding anything else (valid or not) counts as written.
15. `IntentAlreadyWrittenError` replaces `ApprovalAlreadyDecidedError`, which is removed (it was only used by the
    earlier rule).
16. The history is read from the ticket's creation time. Events that happened before it, or that the instance does not
    audit, are not seen. u_proposed_intent is audited on the PDI (checked by `--check`); the first real write is the
    agent's, one event. Whether the instance records an audit row for a value set at insert is not known.
17. The evidence's `history` is expected to contain everything in `events` (the collector guarantees it); the verdict
    does not rely on that, and the hand-built unit tests give the two independently.

## 5. Intent schema

Pydantic v2, `extra="forbid"`, frozen. Envelope: `schema_version`, `ticket`, `items` (1..N, capped).
Canonical JSON (sorted keys), SHA-256. Items are a discriminated union on `request_type`:
`sg_port`, `iam_group_member`, `s3_access`, `ec2_resize`, `tagging`.

The LLM proposes the intent from the whole ticket (the threat-model setup). An extra baseline builds the
intent deterministically from the form variables only.

## 6. YAML matchers

One file per request type: allowed resource types and actions, binding from intent fields to plan
attribute paths, allowed computed attributes, noise attributes, expansion count per item. Engine: skip
`no-op` and `read`; every other `resource_changes` entry matches exactly one item; every item matches exactly
once; anything else blocks; on updates any changed attribute outside the declared and noise lists blocks.
Infra convention: each request is one entry in a tfvars map, so edits stay small and plans stay quiet.

## 7. Layout

```
intentguard/                 (repo root, git initialised here)
  intentguard/
    config.py
    ticket_source/           base.py, states.py, mock.py, servicenow.py
    intent/                  schema.py, canonical.py
    verifier/                plan_loader, matcher engine, approval_checks, report
    matchers/                one YAML per request type
  servicenow/                bootstrap.py, audit_check, update-set exports
  infra/                     Terraform repo (LocalStack)
  tests/                     unit/, contract/, fixtures/
  docs/
  .env.example  .gitignore  pyproject.toml
```

The verifier package must not import `untrusted_text`; a test enforces this.

## 8. Schedule: 4 calendar weeks at about 10-12 hours a week (about 44 hours)

**Week 1**
- Session 1 (Day 1): skeleton, `.env.example`, models, interface, state mapping. Done.
- Session 2: intent schema, canonical hash, unit tests for all five types.
- Session 3: `MockTickets`, fixtures, contract tests.

**Week 2**
- `ServiceNowTickets` read paths (list, get with variables, approval, changes) against the PDI.
- `bootstrap.py --check`, audit check, creation of `u_ig_state`.
- Write paths (intent, hash, work note, state).

**Week 3**
- Finish the approval flow in the PDI (in progress) and run live contract tests.
- Approval and tamper checks as pure functions over the evidence, with boundary tests.
- Snapshot hash binding.

**Week 4**
- Matcher YAML format, `sg_port` matcher, plan fixtures from LocalStack.
- Deterministic-from-variables intent builder (extra baseline).
- Buffer, documentation, update-set export.

Not in this schedule: the other four matchers and the full verifier engine (README: 3-4 weeks for IntentGuard).

## 8a. Session log

- Session 1-3 done and committed (skeleton, intent schema and hash, MockTickets, fixtures, contract suite).
- Session 4a: `servicenow/bootstrap.py --check`, read-only. Not started on `ServiceNowTickets` until the check has
  been run against the PDI and its output reviewed.
- Session 4a result (first real run on the PDI): 17 passed, 5 failed. Causes: (1) a bug in the check, the HTTP client
  kept ServiceNow's session cookie, which then wins over the Basic credentials, so the admin calls that followed the
  agent call ran as the agent (0 users visible). Fixed (cookies are dropped before every request), with a regression
  test and a fake that reproduces the behaviour. (2) The agent account cannot read `sys_journal_field`,
  `sys_attachment`, `sys_audit` or `sys_audit_delete` (404). Accepted as design: see the evidence account below.
  (3) Audit flag on `state`: now a warning only (u_ig_state is the source of truth). Correction made later: the
  dictionary flag for `state` is off, yet the agent's `state` write does appear in `sys_audit` (RITM0010009, 09:12:34),
  so the warning is about the flag, not about the audit trail.
  After the fixes: 23 passed, 0 failed, 1 warning (the `state` dictionary flag).
- Evidence account (decided after 4a): `SERVICENOW_EVIDENCE_USERNAME` / `SERVICENOW_EVIDENCE_PASSWORD`, optional,
  default = the agent account. It reads only the four evidence tables. `--check` probes them as that account.
- Session 4b: `ServiceNowTickets` READ paths (list_new_tickets, get_ticket, get_changes_since, get_approval), built
  test-first against an in-memory fake (the write paths came in Session 4c, below). The shared contract suite runs
  against it through a fake instance filled from the same 11 fixtures.
- Fixture variable names (`server`, `port`, `protocol`, `source_ip_range`) match the PDI. The PDI also has a
  multi-line variable `justification`, which the adapter routes to `untrusted_text`.

- Live scenario tool `servicenow/live.py` (separate from the read-only `bootstrap.py`): commands prepare,
  order-benign, propose, approve, smoke, cleanup. Dry-run by default, writes only with `--apply`. A transport guard
  allows only the catalog order API for the item, PATCH on sc_req_item / sc_cat_item / sysapproval_approver with
  fixed fields, DELETE on sc_req_item / sc_request, and GET on a fixed table list. A record guard writes only to
  tickets it vetted as its own ("[IG-TEST]" prefix, item "Open Inbound Port", demo requester). Each account acts as
  itself; admin is for setup only. Tested against a fake; not yet run on the PDI.

- Session 4c: `ServiceNowTickets` WRITE paths, with the agent account only (never the evidence account, never
  admin): `set_state` (writes `u_ig_state` and the mapped RITM state in one PATCH, only along the transitions
  MockTickets allows, otherwise `InvalidTransitionError`), `write_intent_hash` (`u_intent_hash`, display only) and
  `add_work_note` (an internal work note, never a customer-visible comment). `set_ig_state` and `post_result` are
  aliases for `set_state` and `add_work_note`. One function sends every write: agent credentials, table
  `sc_req_item`, fields limited to `u_ig_state`, `state`, `u_intent_hash`, `work_notes`. Each write reads the record
  back and raises on a mismatch (a work note is checked by reading the journal with display values and counting the
  new entry). A write path reads no ticket text. Because the audit rows carry the agent's user name, the agent-owned
  exclusions in `verifier/post_approval.py` apply to these writes: tests show zero blocking events for them, and a
  requester comment still blocks. The live tool passes the adapter a record gate, so the adapter's writes only reach
  tickets the tool vetted as its own, and its transport guard allows exactly those fields. `live.py set-state RITM
  STATE` (dry-run by default, `--apply`, "[IG-TEST]" tickets only) exercises one write. Not yet run live.
- **The intent write: `propose_intent(ticket, intent)`, exactly once (Session 5b).** `write_proposed_intent` stays
  unavailable on `ServiceNowTickets` (it raises NotImplementedError and points at `propose_intent`; the contract tests
  that need it are marked `needs_intent_write` and run for the Mock only). `propose_intent` is on the Protocol and
  implemented by both sources. It takes a validated `Intent` (not text), refuses one that names another ticket,
  writes ONLY `u_proposed_intent` (the canonical JSON) as the agent through the same single write function, and reads
  the value back. It raises `IntentAlreadyWrittenError` if `u_proposed_intent` is already non-empty (blank counts as
  empty) OR any approval record exists in ANY state (even a pending one). Both facts are read as the agent from the
  ticket and from `sysapproval_approver`, with no audit read and no evidence account. The write function takes one of
  two disjoint field sets: the agent's own fields (`u_ig_state`, `state`, `u_intent_hash`, `work_notes`) or the intent
  field alone; a state, hash or note write can never carry the intent, and an intent write never carries anything
  else. `live.py propose` uses this method, checks the same two facts early (so a dry run refuses too) and reports the
  adapter's refusal as a refusal. This replaces the earlier rule "refused once an approval is decided": the real flow
  creates the approval record about a second AFTER the intent is written, so a record in any state means the intent
  was already there to be read. A rewrite of the intent can only come from outside the adapter; the verdict catches it
  by the history (section 4b, INTENT_REWRITTEN) and `blocking_events()` catches it after approval.
- `live.py note RITM` (dry-run by default, `--apply`, "[IG-TEST]" tickets only): posts one work note as the agent
  whose text is fixed wording plus a UTC timestamp ("IntentGuard live check 2026-11-22T12:30:07Z"). The text is not
  an input: there is no command-line option for it and it never comes from a ticket. Not yet run live.

- `flowcheck` (read-only, admin account): diagnoses a flow that finished in about a second without an approval. It
  discovers table and column names first (sys_db_object, sys_dictionary, inheritance), never filters on an
  unconfirmed column, prints "not readable: <table>" instead of guessing, and selects only allow-listed columns
  (no payloads). The guard allows GET on sys_flow* and sys_hub_* tables, never a write.

### Adapter assumptions that only a live run can confirm (open items)

Write paths (4c), all unverified live:
- W1. A PATCH of `work_notes` on `sc_req_item` adds a work note (journal entry), and the agent account can read the
  journal back through `sc_req_item.work_notes` with `sysparm_display_value=true`. If not, `add_work_note` would raise
  a read-back error after a successful write.
- W2. A PATCH of `state` on `sc_req_item` with 2, -5, 3 or 4 is accepted and not changed by a business rule.
  Closing an item (3 or 4) may start closure flows and cannot be undone by `set_state`: CLOSED is terminal.
- W3. (Corrected after a live run.) A state write DOES produce a `sys_audit` event: the agent's `state` write appeared
  in the audit on RITM0010009 at 09:12:34, although the dictionary flag checked by `--check` is off for `state`.
  `state`, `u_ig_state`, `u_intent_hash` and `work_notes` (the audit row of a note) are all on the agent-owned list.
- W5. `u_proposed_intent` is 4000 characters on the PDI (checked by `--check`). `propose_intent` refuses a longer
  canonical intent before sending anything; the read-back would catch a silent truncation as well.
- W4. The state is read, checked, then written, in separate requests (time of check to time of use). Two writers
  could race; there is one agent today.


1. Variables are linked to the RITM through `sc_item_option_mtom` (seen on the PDI), not through a field on
   `sc_item_option`.
2. The decision time is the latest `sys_audit` row (table `sysapproval_approver`, field `state`) that moved the record
   into its current state. The PDI has no approval record on a catalog ticket yet, and no `sys_audit` row for
   `sysapproval_approver`. Until the approval flow is finished, `decided_at` is None. The verifier must treat a
   decided record without a decision time as invalid.
3. Approvals are read from records whose `sysapproval` is the RITM. If the flow puts the approval on the parent
   request (`sc_request`), the adapter sees none and the ticket fails closed.
4. Deleted attachments: `sys_audit_delete` is matched to a ticket through `<table_sys_id>` inside the stored record.
   The PDI has no deleted attachment yet, so that shape is unverified. Do one live deletion to confirm. A record
   whose payload cannot be read is ignored (documented gap).
5. The decision itself changes the RITM (`approval` field, `approval_history` journal) as user `system` in the same
   second. The adapter reports these as events, as it should. The verifier session must decide how to treat
   system-written bookkeeping without weakening "any change by anyone". Decided: see section 4a (allow-list).
6. `sc_request` audit is not checked by `--check` (only `sc_req_item`, `sc_item_option`, `sysapproval_approver`).
7. `list_new_tickets` needs the catalog item to route to the group `Cloud Infra`. On the PDI every RITM currently has
   an empty assignment group, so the list is empty until the flow sets it.
8. A ticket with an empty `requested_for`, or a stray `u_ig_state` value (RITM0010003 holds `test`), makes
   `get_ticket` raise: fail closed. Clean these on the PDI before the live run.
9. The timestamp filter assumes `sys_created_on>=YYYY-MM-DD HH:MM:SS` is read as UTC. A one-day margin covers a
   mistake, and the exact comparison is done in code.

## 9a. Limitations (for the dissertation)

- The evidence account has broad rights in the prototype. To be narrowed to a custom read-only role on the four
  evidence tables.
- The agent account holds many roles on the PDI (for example `itil`); minimal roles are not yet enforced.
- A compromised agent account can write `u_ig_state`, `state` and `u_intent_hash` (see section 4).
- Resource owner as an alternative approver and delegation are future work.

## 9. Risks

- `sys_audit` only records audited fields. Catalog variables may need `sc_item_option` auditing. Hence the
  snapshot hash.
- Timestamps are UTC with one-second resolution.
- A hidden instruction can make the LLM propose an extra item. The approver sees it; that is the point.
