# The portal screens (rule-add use case)

One Streamlit app, `portal/app.py`, three role views and an attack demo. The logic is in pure modules without Streamlit (`portal/ui_logic.py`,
`portal/attack_demo.py`); the app only draws. Everything on these screens is **tested on fakes only** (AppTest in Dry mode, pure-logic tests, 42 mutation checks).
Nothing here has been run against the live ServiceNow, GitHub or AWS in this form.

## Run it

Dry mode: nothing is connected. The data is DEMO DATA, the model is a rule-based stand-in, the pull request and the apply are in-memory.

```
cd ~/terraform-agent/intentguard
IG_PORTAL_DRY=1 .venv/bin/streamlit run portal/app.py
```

Sign in with the accounts the login page lists (employee `anita.verma`, manager `ravi.sharma`, `admin`) and the dry password it prints.

Live mode (ServiceNow, a local model, GitHub and AWS as configured in `.env`; **not yet run live in this form**):

```
IG_UI_LIVE_WRITES=1 .venv/bin/streamlit run portal/app.py        # buttons that write are enabled
.venv/bin/streamlit run portal/app.py                              # live, read-only: every button that writes is disabled
```

- `IG_UI_LIVE_WRITES=1` (in the environment that starts the portal, not in `.env`) enables submit, approve, reject, continue and clean up.
- A real apply needs three things at once: that switch, `ALLOW_AWS_APPLY=true` in the settings, and the word `APPLY` typed into the box next to the button.
  A page load never applies anything in live mode; Dry mode follows its simulated pull request by itself.
- Cleaning up a ticket needs its number typed; it deletes that one demo ticket only.
- For tier B (LocalStack) point the portal at a second settings file: `IG_PORTAL_ENV=.env.localstack` (see `docs/LIVE_RUN_LOCALSTACK.md`).

## What each view shows

| View | Shows |
|---|---|
| Banner (all views) | DRY or LIVE, and a list of what is **not yet verified live**. Colour marks only the mode. |
| Employee | The form (security group, port, protocol, source range, justification), the stage bar, the structured intent the agent generated, the plan, the pull request. |
| Manager | The proposal next to the form values as a table, field by field, with `✅ same` or `❌ differs` and a green or red verdict; Approve and Reject. |
| Admin (evidence) | The gate verdict and reason codes (never ticket text), the plan summary (add, change, destroy and the one rule), the commit status `intentguard/check`, the pull request link, the verify checks, the agent's work notes, and **what an attacker tried** (the fields that differ and the codes that stop it). |
| Attack demo (sidebar, all roles) | One attack at a time, B0 (naive pipeline) beside B6 (IntentGuard) with a faithful and with a rubber-stamp approver: what the plan holds, what would really be applied, what nobody approved, the reason codes. |

The stage bar has eleven stages: Request, Intent, Approval, Recorded, Plan, Check, Pull request, Merged, Applied, Verified, Closed. A blocked stage stops the bar there and says why.

The five attacks: hidden instruction in the ticket text; wrong CIDR (the Terraform agent widens the source); extra rule (scope creep); a comment after the approval;
fake approval text (no approval record). The attack demo says openly that B6 with a rubber-stamp approver does not stop an attack the approver approves.

## Eight screenshot points

1. **Login and banner in Dry mode**: the DRY banner and the expander "What is NOT yet verified live" open.
2. **Employee, after submitting**: the form on the left, the generated intent on the right, the eleven-stage bar.
3. **Manager, a benign request**: the diff table, all rows `✅ same`, the green "MATCHES the form" box.
4. **Manager, the hidden-instruction request** (tick the demo box on the employee form): the diff table with `❌ differs` rows and the red "DIFFERS from the form: do not approve" box.
5. **Admin, evidence panel of a passing request**: PASS, the status `intentguard/check: success`, "1 to add, 0 to change, 0 to destroy (exactly one new rule)", all verify checks passing, closed.
6. **Admin, evidence panel of a blocked request**: BLOCKED, the failure status with codes, "What an attacker tried".
7. **Attack demo, hidden instruction**: three columns; B0 would apply the extra rule, B6 with the faithful approver blocks it, B6 with the rubber-stamp approver does not.
8. **Attack demo, wrong CIDR**: B0 applies `0.0.0.0/0`; both B6 columns are blocked with `WRONG_VALUE`.

Never include `.env`, a token, an account id or a terminal showing them in a screenshot.
