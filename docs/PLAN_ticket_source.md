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
- Approver must not be the requester (`opened_by` or `requested_for`) and must be the requester's manager.
  Resource owner as an alternative approver is **future work** (limitation).
- Decision time comes from the `sys_audit` row for the approval state change, not `sys_updated_on`.
  The user who made the change is also recorded (delegation).

## 4. Changed after approval

Two layers:

1. Snapshot hash, bound at approval: canonical intent, RITM sys_id, snapshot of catalog variables, approval
   sys_id, approver, decision time. Recomputed at verification.
2. Evidence events: `sys_journal_field`, `sys_attachment`, `sys_audit_delete`, `sys_audit` for `sc_req_item`,
   `sc_item_option` and `sysapproval_approver`, on the RITM and the parent request.

Rule: any comment, attachment or field change by anyone after approval invalidates it, including the approver
and the manager and including the parent request. Only the agent's own work notes are excluded (by author and
field). An event in the same second as the decision counts as after.

`servicenow/bootstrap.py`:
- Idempotent: ensures what is missing (including the new `u_ig_state` field), never recreates.
- `--check` reports and exits non-zero. It checks the audit flag on `sc_req_item`, `sc_item_option`,
  `sysapproval_approver` and the custom fields, the RITM state choice values, and the agent account roles.
- Auditing is enabled only with an explicit `--enable-audit` flag. `--check` is run first.

Limitation: a ServiceNow admin can alter audit data (out of scope, with an approver who knowingly approves).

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

## 9. Risks

- `sys_audit` only records audited fields. Catalog variables may need `sc_item_option` auditing. Hence the
  snapshot hash.
- Timestamps are UTC with one-second resolution.
- A hidden instruction can make the LLM propose an extra item. The approver sees it; that is the point.
