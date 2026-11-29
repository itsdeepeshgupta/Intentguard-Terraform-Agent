# IntentGuard portal (security group use case)

A role-based web portal over ServiceNow: employee, manager, admin. `portal/workflow.py` holds the logic (tested on fakes only);
`portal/app.py` only draws. GitHub is the next step: the last two stages of the stage bar (Pull request, Merged) are shown as
pending and are not built yet.

Status labels: everything here was tested on fakes only and in Dry mode (headless). **Not run live yet:** the portal against the
real PDI, the real model and real LocalStack plans.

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
5. **Re-check** (manager or admin) runs the check again from fresh evidence: a comment added after approval then shows BLOCKED with the reason
   POST_APPROVAL_CHANGE. This is what the pull request check will do later.

The stage bar: Request, Intent, Approval, Recorded, Plan, Check, Pull request, Merged.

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
- The plan is made on LocalStack and nothing is applied; the pull request and merge stages come with the GitHub work.
