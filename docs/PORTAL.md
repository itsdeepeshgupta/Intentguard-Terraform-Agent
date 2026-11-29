# IntentGuard portal (security group use case)

A role-based web portal over ServiceNow: employee, manager, admin. `portal/workflow.py` holds the logic (tested on fakes only);
`portal/app.py` only draws.

Status labels: everything here was tested on fakes only and in Dry mode (headless). **Not run live yet:** the portal against the
real PDI, the real model, real LocalStack plans, and GitHub. In Dry mode the pull request, the reviewer's merge, the apply and the
verification are stand-ins (`portal/scm.py` MockScm, `portal/apply.py` MockApplier). The real GitHub backend and the real applier
(terraform apply on LocalStack, then aws describe calls) are **not built yet**; without them (live mode today) the pipeline stops
after the check and the last three stages show "source control is not connected".

## Accounts and roles

The role comes from the account, never from a choice on the screen. The password is checked by ServiceNow itself and is not kept.

| Account (demo) | Role | Can do |
|---|---|---|
| `anita.verma` | Employee | submit a request, follow it, add a comment |
| `ravi.sharma` | Manager | see pending approvals (form next to the agent's intent), approve or reject, re-check |
| `admin` | Admin | status lights, all demo tickets, continue a stuck pipeline, clean up, results tab |

Any other account is refused with the same message as a wrong password. Limit (state it in the thesis): demo-grade sign-in on a local
Streamlit app, not multi-user hardened; a real deployment should use ServiceNow single sign-on.

## The flow

1. **Employee submits** (as `anita.verma`): the ticket is ordered, the `[IG-TEST]` marker is added, the agent (model) reads the whole ticket
   and writes a structured intent into the ticket, once.
2. **ServiceNow flow** creates the approval for the manager.
3. **Manager decides** in the portal (through ServiceNow, as `ravi.sharma`). The page warns when the intent differs from the form.
4. **After an approval the automation runs**: what was approved is recorded locally, the Terraform agent makes the variables from the
   approved intent only, a Terraform plan is made on LocalStack, IntentGuard checks it, and the verdict is written to the ticket as one work note.
5. **Pull request** (needs a source-control backend): after a PASS the agent opens one pull request whose description lists Request,
   Requested by, Approved by, Resource, Action, Type and Change (structured values only, never ticket text), with the diff of the
   variables file. A human reviewer merges it.
6. **Merge, apply, verify, close**: when the pull request is merged the check is run again from fresh evidence (a comment added
   since approval blocks the apply). Then the change is applied, the created resources are verified, and the agent closes the ticket.
   Any failure keeps the ticket open and blocked.
7. **Re-check** (manager or admin) runs the check again from fresh evidence: a comment added after approval then shows BLOCKED with the reason
   POST_APPROVAL_CHANGE. This is what the pull request check will do later.

The stage bar: Request, Intent, Approval, Recorded, Plan, Check, Pull request, Merged, Closed. Each request also shows one live status
for the dashboard: Running pipeline, Awaiting approval, PR awaiting review, PR merged (applying), Verifying resources, Resolved and
closed, Blocked. The Triage card names the service from the catalog item and the form fields (no model, no free text).

### Agent messages and ticket state

The agent's messages (the Conversation card) are written to the ticket as internal **work notes**, never as customer-visible
comments: a comment by the agent after approval would count as a post-approval change and void the approval. The ticket state
follows the allowed graph: proposed, approved, pr_open, verified, closed (blocked on any failure). A move the graph forbids is
skipped, not forced. Closing the ticket sets the request item to Closed Complete through the same adapter write as the other states.

## Run it

```bash
cd ~/terraform-agent/intentguard
# services: LocalStack and Ollama (see docs/DEMO.md), the PDI awake, a .env with the four accounts
.venv/bin/streamlit run portal/app.py --server.headless true            # live: http://localhost:8501
IG_PORTAL_DRY=1 .venv/bin/streamlit run portal/app.py --server.headless true   # rehearsal on DEMO DATA (password: demo)
```

Settings by environment variable: `IG_PORTAL_MODEL` (default `qwen2.5:3b`), `IG_PORTAL_ENV` (default `.env`), `IG_PORTAL_DRY=1`.

Use two browser windows (employee in one, manager in the other): they share one process and `data/portal.db` (git-ignored), and ServiceNow
holds the rest.

## Limits

- The portal works for the demo accounts only (the live tool's record guard ties a request to the demo requester).
- Only the security group request type is built.
- The plan is made on LocalStack; the apply and verify steps exist only as a stand-in until the real applier is built.
