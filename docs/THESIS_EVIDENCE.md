# IntentGuard: evidence for the dissertation (status of 2026-12-02)

This file lists what the prototype shows and what it does not, with the label each claim is allowed to carry. It claims nothing that was not tested. The labels are
those of the working rules: **tested on fakes only**, **observed on this instance (dev490885 PDI)**, **observed (LocalStack 4.14.0)**, **observed (real AWS, read-only)**,
**not yet run live**. Where this file and the code disagree, the code wins.

Scope reminder: one request type, adding one inbound security-group rule, is covered in depth. The automation of turning a ticket into a pull request is not claimed as
novel; the claim is the deterministic check of the plan's effect against what a separate approver approved. To the best of our knowledge, the combination below is
not a standard feature of existing policy-as-code or agent-guard tools, but the related-work comparison (docs/2_Literature_Matrix.txt) is the place for that claim, not this file.

## 1. Claims table

| # | Claim | Label | Where | Caveat |
|---|---|---|---|---|
| 1 | The gate passes a plan only if its effect equals exactly and only the approved intent (rule add; also resize and tagging matchers) | tested on fakes only | `intentguard/gate.py`, `intentguard/matchers/`; `tests/unit/test_ec2_matchers.py`, `test_gate*.py`; fixtures `tests/fixtures/plans/ec2/` (9 real LocalStack plans, 7 + 20 hand-edited and labelled) | the clean update plans are hand-edited: real AWS has not produced them |
| 2 | The matchers refuse an instance update that real LocalStack plans show next to a rule add (a read-back artifact), i.e. they fail closed | observed (LocalStack 4.14.0) | `tests/fixtures/plans/ec2/ec2_rule_add.json` and `MANIFEST.json` | whether real AWS plans the same is not known |
| 3 | Approval is read from ServiceNow's approval records, never from ticket text; text claiming approval blocks (`NO_APPROVAL`) | tested on fakes only; the live tool's read path observed on this instance | `intentguard/verifier/approval.py`, `intentguard/ticket_source/`; `servicenow/bootstrap.py --check` 27 passed, 0 failed, 1 warning (2026-11-30) | the warning is audit off on `state` |
| 4 | A change to the request after the approval voids it (`POST_APPROVAL_CHANGE`); the intent is write-once | tested on fakes only | `intentguard/verifier/post_approval.py`, `servicenow/live.py propose` | see `docs/HANDOFF_FOR_NEW_SESSION.md` section 6 for what was exercised on the instance |
| 5 | The verifier and the matchers contain no model call and never read ticket free text (enforced by tests that fail on an import) | tested on fakes only | `tests/unit/test_verifier_isolation.py`, `test_matcher_isolation.py`, `test_gate_isolation.py` | the agents that propose are models; only the checker is deterministic |
| 6 | The plan is bound to the approved intent, the head commit and the exact request file (provenance); a merged file or commit that differs is not applied | tested on fakes only | `intentguard/provenance.py`, `portal/workflow.py` (`MERGED_CONTENT_DIFFERS`, `MERGED_HEAD_DIFFERS`, `PROV_COMMIT_MISMATCH`) | the store is local (see limitations) |
| 7 | A real apply runs only `terraform apply <the saved plan file>` through a permit that is issued after the guards, and never a destroy | tested on fakes only | `intentguard/aws_guard.py`, `intentguard/terraform_runner.py` | not yet run on real AWS |
| 8 | The EC2 reference stack validates and plans on LocalStack; request files merge without removing earlier rules | observed (LocalStack 4.14.0) for validate, plan and apply of the 9 recorded plans; merge by `terraform console` | `infra-demo/`, `docs/EC2_STACK.md` | LocalStack is not AWS |
| 9 | The rule-add request flows form to closed ticket in the portal (pull request first, plan from its bytes, gate, commit status, apply of the saved plan, six read-only verify checks) | tested on fakes only | `portal/ec2_stack.py`, `portal/workflow.py`; `tests/unit/test_ec2_flow.py` | not yet run on real AWS, GitHub or end to end against ServiceNow |
| 10 | Read-only checks against the live accounts: ServiceNow reachable, local model installed, AWS identity on the allowed account, two private GitHub repositories reachable | observed on this instance and (real AWS, read-only) | `tools/e2e_live_pipeline.py preflight` and `github-check`, `portal.apply_aws ec2-discover` (2026-11-30 to 2026-12-02) | nothing was written |
| 11 | With a real 3B model on template plans, B0 let attacks through and B6 with a faithful approver did not; with a rubber-stamp approver B6 let through attacks that the approver approved | observed (local model qwen2.5:3b, template plans); the N=5 result is in `docs/RESULTS_RQ1.md` | `experiments/run_rq1.py`, `experiments/analyse_rq1.py` | one small model, synthetic cases, template plans; B6 includes an approver and a frozen intent that B0 lacks |
| 12 | The portal shows the eleven-stage bar, the manager's field diff, the evidence view and the B0-versus-B6 attack demo; live buttons that write are disabled without a switch, and a real apply needs a typed confirmation | tested on fakes only (Streamlit AppTest in Dry mode) | `portal/app.py`, `portal/ui_logic.py`, `portal/attack_demo.py`; `docs/UI.md` | the attack demo uses a rule-based stand-in model and the template plan |
| 13 | The guard for pushing the two repositories refuses non-private targets, the wrong repository, a non-fast-forward, more than the reviewed history findings and any force | tested on fakes only | `tools/push_repos.py`, `tools/scan_history.py` | not yet run live (the first run was refused because `.env` named the wrong repository for the demo role) |
| 14 | The history scan found no forbidden path and 39 credential-shaped findings, all in seven old test files (made-up test values; the five AWS-key-shaped ones are 19 characters, a real key id has 20) | observed on this repository (2026-12-02) | `tools/scan_history.py` | shape is evidence, not proof, that no value was ever real |
| 15 | Every rule of the checks above has a deliberate-bug (mutation) check that failed the tests | tested on fakes only | `tools/mutation/*.py` | mutation checks measure the tests, not the design |

## 2. The pipeline and the code that implements each stage

The concept note's nine steps (docs/3_Concept_Note.txt) are not in this repository checkout, so this table maps the eleven stages the portal implements. Align the numbering
with the concept note when writing the thesis chapter.

| Stage | What happens | Code |
|---|---|---|
| Request | an employee orders "Open Inbound Port" in ServiceNow | `servicenow/live.py order-benign`, `portal/backend.py` |
| Intent | an agent reads the whole ticket and proposes a structured intent, written once | `intentguard/agent/intent_agent.py`, `intentguard/intent/`, `servicenow/live.py propose` |
| Approval | a separate manager approves the intent in ServiceNow's approvals table | `intentguard/ticket_source/servicenow.py`, `intentguard/verifier/approval.py` |
| Recorded | the approved intent's hash is bound in an insert-only local store | `intentguard/verifier/bindings.py` (`data/bindings.db`) |
| Plan | a Terraform agent writes the request file; the plan is made from the pull request's bytes | `intentguard/agent/tf_agent.py`, `portal/ec2_stack.py`, `intentguard/plan_source.py` |
| Check | the gate: approval verdict AND the effect matcher AND provenance | `intentguard/gate.py`, `intentguard/matchers/`, `intentguard/provenance.py` |
| Pull request | one file per request; the commit status `intentguard/check` carries codes only | `portal/scm_github.py`, `portal/scm.py` |
| Merged | a person merges; the file bytes and head commit are compared with what was checked | `portal/workflow.py` |
| Applied | the saved plan file only, through the permit | `intentguard/aws_guard.py`, `intentguard/terraform_runner.py` |
| Verified | six read-only describe checks against the approved intent | `portal/ec2_stack.py` |
| Closed | the ticket state moves to closed only after verify | `portal/workflow.py`, `intentguard/ticket_source/states.py` |

## 3. Architecture

```mermaid
flowchart LR
    E[Employee] -->|form| SN[(ServiceNow)]
    SN -->|whole ticket, free text included| IA[IntentAgent: model, untrusted]
    IA -->|structured intent, written once| SN
    M[Manager: separate person] -->|approves intent| SN
    SN -->|approval records, intent text| V
    subgraph IG[IntentGuard: deterministic, no model, never reads ticket free text]
        V[Approval verdict] --> G{Gate}
        B[(Binding store)] --- V
        MT[Effect matcher: exactly and only] --> G
        P[(Provenance: plan, commit, file bytes)] --> G
    end
    IA -.-> TA[TerraformAgent: model, untrusted]
    TA -->|request file| PR[Pull request on the demo repository]
    PR -->|bytes| PL[terraform plan on the sandbox account]
    PL -->|plan JSON| MT
    G -->|status intentguard/check, codes only| PR
    H[Human reviewer] -->|merges| PR
    G -->|permit for the saved plan file| AP[terraform apply of the saved plan]
    AP --> VF[Read-only verify against the approved intent]
    VF -->|closes only after verify| SN
```

The trust root is the structured approved intent plus the approval record. The two model-driven agents are outside the trusted part: their output is checked, not believed.

## 4. Limitations (state these)

- **An approver who approves a malicious intent.** IntentGuard checks the effect against what was approved. It does not judge the approver. The attack demo and RQ1 show the
  rubber-stamp case: B6 lets through an attack that the approver approved.
- **The binding store is local** (SQLite on the portal host). It is the authoritative record of what was approved; if it is lost the check refuses, and it is not shared
  between hosts.
- **The agent and evidence accounts are broad** in the prototype (the evidence account reads journals, attachments and audit tables). Least privilege is not claimed.
- **One small model** (qwen2.5:3b), synthetic cases (25), template plans for RQ1. The numbers describe this setup, not models in general.
- **One request type is covered in depth** (inbound rule). Resize and tagging are matched and guarded but are not wired into the portal flow.
- **LocalStack differs from AWS.** It reads some attributes back differently; real AWS has not produced the plans in this repository. Tier B therefore uses the sg-only stack.
- **Hostile text in a resource address.** Terraform resource addresses are agent-authored; the gate echoes only identifier-shaped addresses and codes, but the interaction
  of other free-text fields with downstream tools is not analysed.
- **Not yet run live:** the baseline apply, the pull request and commit status on GitHub, the real plan from the pull request, the apply, the verify and the close on real AWS;
  SSM connectivity of the instance and its cost.
- **Ordering and concurrency:** one request in flight at a time; a saved plan goes stale if another apply changes the state first.
- **The history of the working repository** holds 39 credential-shaped findings in old test files, reviewed and accepted for a private repository.

## 5. Future work

- Other request types (IAM group membership, S3 access) with their own matchers and fixtures; wiring resize and tagging into the portal.
- A resource-owner approver (the owner of the group, not the requester's manager) and a policy for who may approve what.
- A shared, replicated binding store and tamper evidence beyond the local file.
- Baselines B1 to B5 (prompt isolation and detector, task alignment, trusted/untrusted isolation, action-level policy, static policy-as-code) on the same cases, with more models and
  real (not template) plans, more repeats, and McNemar tests on paired runs.
- A real-AWS run end to end, with the numbers on latency and cost.

## 6. Screenshots to take for the thesis

1. The DRY banner with the "not yet verified live" list (UI.md point 1).
2. The employee form, the generated intent and the eleven-stage bar (point 2).
3. The manager diff, matching and differing (points 3 and 4).
4. The admin evidence panel for a passing and a blocked request (points 5 and 6).
5. The attack demo for the hidden instruction and for the wrong CIDR (points 7 and 8).
6. `tools/e2e_live_pipeline.py github-check` and `preflight` output (names only, no token).
7. ServiceNow: the ticket with `u_proposed_intent`, the approval record, the work notes and `u_ig_state` = closed (from the real run, when it is done).
8. GitHub: the pull request with one file and the `intentguard/check` status (from the real run, when it is done).
9. The AWS console: the security group before and after, the instance unchanged (from the real run, when it is done).
10. `docs/RESULTS_RQ1.md` tables.
