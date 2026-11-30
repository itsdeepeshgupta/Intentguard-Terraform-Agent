# Live run: one inbound-rule request through the EC2 stack

One request, from the ServiceNow form to a closed ticket: the agent proposes an intent, a manager approves, the portal host opens a pull
request with one request file, plans on the sandbox account **from that file**, runs the gate and posts the commit status
`intentguard/check`; a person merges; the portal host checks again, applies the **saved plan file**, verifies with read-only calls, and
closes the ticket.

**Status of this document.** Every command below exists and is tested on fakes only. The read-only steps 0 and 1 were run on 2026-11-30
(results in the report that came with this change). **Nothing from step 2 on has been run live.** Where a step can surprise you, it says so.

**Run the commands ONE AT A TIME, never pasted as one block.** A pasted block once failed because `$RITM` was empty and every later step ran on nothing. After step 4 the new ticket number is in `data/last_ritm.txt`; at any point `PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py next` (read-only) prints the ONE next command and who must run it.

Commands run from `~/terraform-agent/intentguard` in WSL. `PYTHONPATH=.` is only needed for `tools/e2e_live_pipeline.py`.
Never paste a `.env` value, a key or the token into a screenshot, a ticket or a chat.

## What happens, and who does it

| Step | Who | What |
|---|---|---|
| 1 | employee (requester account) | orders "Open Inbound Port" for `example-app-sg` |
| 2 | agent (local model) | proposes the intent; written once; marked if it differs from the form |
| 3 | manager (approver account) | approves in ServiceNow |
| 4 | portal host | records the approval, opens the pull request (one file), plans from its content, runs the gate, posts the commit status |
| 5 | **a person** | reviews and merges the pull request on GitHub. The portal never merges, approves or deletes |
| 6 | portal host | compares the merged file and head commit with what was checked, checks again, applies the saved plan, verifies, closes |

The request file is `environments/sandbox/requests/<TICKET>.tfvars.json`: one rule, keyed by the ticket number in lower case.

## Before you start (once)

1. `.env` (never printed by any command here): `TARGET=aws`, `AWS_REGION`, the AWS credentials or `AWS_PROFILE`,
   `ALLOWED_AWS_ACCOUNT_IDS`, `ALLOWED_VPC_IDS` (the sandbox VPC), `GITHUB_REPO` (the **demo infra repository**: the only repository the portal writes to), optionally `GITHUB_REPO2` (the **working repository**: never written to
   by the portal; `GITHUB_SOURCE_REPO` is accepted as an alias; the loader refuses it if it names the same repository as `GITHUB_REPO`, in any letter case or URL form),
   **one** `GITHUB_TOKEN` for both. Each repository may be written as `owner/name`, `https://github.com/owner/name`, the same with a trailing `.git` or `/`, or `git@github.com:owner/name.git`: it is normalised to `owner/name`. Any other host, a `user:token@` part, a query,
   a fragment, an extra path segment or a dots-only owner or name is refused, and the message names the variable only. One token, two repositories: the portal writes to `GITHUB_REPO` only,
   `IG_EC2_BASELINE_FILE` (step 3 below) and the ServiceNow settings. You edit `.env` by hand; Claude Code only edits `.env.example`.
   Keep `ALLOW_AWS_APPLY=false` until step 3 and set it to `true` only for steps 3 and 9.
   The GitHub token is fine-grained and limited to the one demo repository: Contents, Pull requests **and Commit statuses**, read and
   write; Metadata, read. Without the Commit statuses permission the check still runs but the status cannot be posted (the ticket says so).
2. The demo repository: push the content of `infra-demo/` as the repository root of a **private** repository (a person does this; the portal
   only adds branches, one file per pull request, and statuses). Prepare a clean copy outside the working repo with
   `PYTHONPATH=. .venv/bin/python tools/prepare_demo_repo.py --out /tmp/infra-demo-push --repo OWNER/NAME`: it copies without `.git`, state or `.env`,
   refuses real VPC, subnet or account ids and any credential-shaped literal, lists the files, and PRINTS (never runs) the git commands, the branch
   protection settings and the token permissions (Contents, Pull requests, Commit statuses read and write; Metadata read). Branch protection on the default branch: a pull request, one approving
   review that is not the requester, the status check `intentguard/check`, no force pushes. The workflow file in `.github/workflows/` is for
   the older layout (it only triggers on `requests/*.tfvars.json`) and does not fire for this stack: the status comes from the portal host.
3. The baseline variables (read-only on AWS):
   `.venv/bin/python -m portal.apply_aws ec2-discover` lists the VPCs and subnets (only `describe-vpcs` and `describe-subnets`, after the identity check).
   Then `.venv/bin/python -m portal.apply_aws ec2-write-baseline --vpc-id vpc-... --subnet-id subnet-...` copies the tracked baseline file to
   `data/baseline.tfvars.json` (git-ignored) with those two ids, refuses a subnet that is not in that VPC, refuses to overwrite without `--force`, and
   prints the two lines to put in `.env` yourself: `IG_EC2_BASELINE_FILE=data/baseline.tfvars.json` and `ALLOWED_VPC_IDS=<the vpc>`. It writes nothing
   to `.env`. The placeholder VPC in the tracked file is refused on purpose: the refusal names the file that was read and says to replace it.
   Prefer a subnet with `MapPublicIpOnLaunch=False` (the stack gives the instance no public IP).
4. Ollama is running with `qwen2.5:3b` (`ollama pull qwen2.5:3b`).
5. **Before any push of the working repository (repo1):** `PYTHONPATH=. .venv/bin/python tools/scan_history.py` (read-only; every commit of every ref; prints only a short
   commit id, a path, a line number and a kind). Exit 0 means clean; exit 1 lists what to look at. Only a person pushes repo1, and only when it is clean. Observed on this
   repository on 2026-11-30: no forbidden path was ever committed, and 39 credential-shaped findings were all in seven old test files (made-up test values; the five
   AWS-key-shaped ones are 19 characters, and a real access key id has 20). Whether any other value was ever a real credential cannot be known from the scan.
6. **Before step 3, a person checks these (not verified by any tool):**
   - **A budget alarm** exists on the sandbox AWS account (AWS Budgets, a small monthly amount with an email alert). The stack costs one `t3.micro` and one 8 GiB volume; nothing here checks that.
   - **The identity in `.env` has only what the baseline and teardown need** and is not an administrator of the account: EC2 (describe, run, terminate, modify tags and security group rules),
     IAM (create and delete the role and instance profile under the path `/intentguard-demo/`, attach the one SSM policy) and SSM parameter read for the AMI lookup. Nothing checks this
     list against your real policy: the first `ec2-baseline` plan will fail with an access error if something is missing, and a broader policy than this is yours to narrow.
   - **The account is a sandbox**: nothing else you care about runs in that VPC.

## GitHub check (read-only: GET only)

```
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py github-check
```

For `GITHUB_REPO` and, if set, `GITHUB_REPO2`, with the one token and GET calls only (a test asserts that no POST, PUT, PATCH or DELETE can be sent):

| Line | Meaning |
|---|---|
| `GITHUB_REPO owner/name is reachable` | `OK` or `FAIL` (the HTTP code is printed, never the body) |
| `owner/name is private` / `is PUBLIC` | `WARN` when public: make it private before the portal writes to the demo repository |
| `owner/name default branch: main` | from the repository answer |
| `owner/name push: yes` | **demo repository: must be yes** (`FAIL` if no; `WARN unknown` if GitHub sends no `permissions` field) |
| `demo repo holds environments/sandbox` | GET of `environments/sandbox/main.tf` on the default branch. `FAIL` with a fixed hint if the repository holds the working project (`intentguard/` at its root) |
| `GITHUB_REPO2 ... is reachable` | the working repository gets **one** GET of its repository answer and nothing else |
| `INFO  owner/name push: yes: this token could write to the working repo; the portal refuses to` | information, never an error |
| `INFO ... is not reachable with this token` | fine and the safest setup: the portal never needs the working repository |

Token scope per repository: the demo repository needs Contents, Pull requests and Commit statuses read and write, and Metadata read. The working repository needs
nothing: prefer a token that cannot reach it. If it can, the portal still refuses to address it (its paths are refused before anything is sent).
**Not yet run live** until you run it; the output on 2026-11-30 is in the report that came with this change.

## 0. Preflight (read-only)

```
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py preflight
```

Expect `OK` on every line except `WARN the baseline exists in the work folder` (not yet) and, if you have not set the optional working repository, `WARN GITHUB_REPO2 is not set`.
It prints `WARN ALLOW_AWS_APPLY is true: set it to false in .env except for the baseline apply and sync` whenever the switch is true (the preflight never applies anything).
The GitHub lines are those of `github-check` (below). They print repository names as `owner/name`, never the token or a header. Then `PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py next` tells you what to do next. Any `FAIL` says what to fix. Screenshot: the output.
If the workflow cannot be built (for example the VPC is not on `ALLOWED_VPC_IDS`) the other layers are still looked at.

## 1. Nothing from an earlier run is left (read-only)

```
.venv/bin/python -m portal.apply_aws ec2-cleanup
```

Expect only `DRY RUN` lines and no `would terminate / would delete`. If it lists something, it carries the tag `intentguard-demo=true`:
decide whether it is yours before step 2.

## 2. The baseline plan (a person; plan only, writes nothing in AWS)

```
.venv/bin/python -m portal.apply_aws ec2-baseline
```

The command first prints `baseline file: <path> (from ...)`: the file it read. Precedence: `--baseline-file`, then `IG_EC2_BASELINE_FILE` (from the environment or `.env`),
then the tracked placeholder file (which is refused). Check that the path is `data/baseline.tfvars.json`.
Expect: `baseline plan checked: creates the security group, the SSM-only role and profile, and the instance; nothing else` and
`PLAN ONLY`. A `baseline plan REFUSED: <codes>` means a guard stopped it; the codes say which.
Terraform needs to reach the AWS provider registry for `init` (network) and read the AMI SSM parameter (a read call on your account).

## 3. Create the baseline (a person; this creates billable resources)

```
export ALLOW_AWS_APPLY=true        # or set it in .env for this step only
.venv/bin/python -m portal.apply_aws ec2-baseline --apply --i-confirm-sandbox
```

It creates: one security group with **no** inbound rule, one role (EC2 trust, the SSM core policy only), one instance profile and one
instance (IMDSv2 required, encrypted root disk, no public IP). The instance is the only EC2 resource any request will ever touch.
Cost: one `t3.micro`, one 8 GiB gp3 volume; free-tier status depends on your account and was not checked.
Check in the **AWS console** (screenshot): EC2 > Instances (`example-app`, tags `intentguard-demo=true`), Security groups (`example-app-sg`,
inbound rules: none), IAM > Roles under path `/intentguard-demo/`.
**Now `unset ALLOW_AWS_APPLY`** (and make sure `.env` says `ALLOW_AWS_APPLY=false`): nothing after this step needs it until step 9.

## 4. Order the request (the employee)

```
.venv/bin/python -m servicenow.live order-benign --server example-app-sg          # dry run: shows what it would order
.venv/bin/python -m servicenow.live order-benign --server example-app-sg --apply
```

It prints a ticket number, `RITM00xxxxx`, and writes only that number to `data/last_ritm.txt` (git-ignored). Use it as `$RITM` below, or let `tools/e2e_live_pipeline.py next` read the file. Do **not** use `servicenow.live cleanup`: it deletes every `[IG-TEST]` ticket.
Check in **ServiceNow** (screenshot): the requested item shows `[IG-TEST] open 443`, the variables `example-app-sg`, `TCP`, `443`, `10.20.0.0/16`.

## 5. The agent proposes the intent (writes once)

```
.venv/bin/python -m servicenow.live propose $RITM --agent ollama                  # dry run: shows the intent and whether it equals the form
.venv/bin/python -m servicenow.live propose $RITM --agent ollama --apply
```

Expect `the agent's intent equals the form: yes` and `recorded in the portal store: the intent equals the form`. If it says `NO. It will be
marked and never applied.` the intent is still written (the approver can see it) but the portal treats the ticket as an attack case: it
plans at most and never opens a pull request or applies. A second `propose` is refused (write once).
With `--agent form` (the default) the intent is built from the form without a model, and it is recorded as equal to the form.
Check in **ServiceNow**: field `u_proposed_intent` holds one JSON item `sg_port`, `example-app-sg`, `tcp`, 443.

## 6. The approval (the manager)

Either click Approve in ServiceNow as the approver, or:

```
.venv/bin/python -m servicenow.live approve $RITM --apply
```

Check in **ServiceNow**: the approval record is `approved`; the activity shows no comment after the approval (a comment voids it).

## 7. Open the pull request, plan from it, gate, status (the portal host)

```
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py status $RITM
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py advance $RITM            # dry run
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py advance $RITM --apply
```

Expect `record: done`, `pull request: done`, `plan: done`, `check: done: PASS`. The portal then writes work notes to the ticket and moves
`u_ig_state` to `pr_open`. A blocked check prints `check: blocked: BLOCKED [CODES]` and the pull request stays open with a **failure** status.
Check on **GitHub** (screenshot): the pull request touches exactly one file, `environments/sandbox/requests/$RITM.tfvars.json`, holding one
rule; the head commit shows the status `intentguard/check` = success ("IntentGuard: the approval and the plan match"); a failure shows
reason codes only.
Check in **ServiceNow**: work notes from the agent ("Approval recorded...", "Pull request #n is open and the check passed..."), `u_ig_state` = `pr_open`.
A risk to know: LocalStack reads some instance attributes back differently from what it was given, so the plan showed an extra "update" next to
the rule and the gate (rightly) blocked it. Whether real AWS does the same is **not known**; if you see `UNSUPPORTED_TYPE` here, look at the plan
before anything else.

## 8. The merge (a person, on GitHub)

Review the diff and merge the pull request in the GitHub page. The portal never merges. Do not edit the file in the pull request: a changed file
or head commit is caught in step 9 (`MERGED_CONTENT_DIFFERS`, `MERGED_HEAD_DIFFERS`, `PROV_COMMIT_MISMATCH`).

## 9. Apply, verify, close (the portal host)

```
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py sync $RITM               # dry run: shows the pull request state
export ALLOW_AWS_APPLY=true
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py sync $RITM --apply --i-confirm-sandbox
```

Expect `apply: done`, `verify: done: verified` (six checks) and `close: done`. The only terraform command that runs is
`terraform apply -input=false -no-color intentguard.plan.bin`, through the permit that `aws_guard` issues after the plan is checked again.
If the plan went stale (another apply changed the state since), terraform refuses it and the ticket stays open: run `advance` again on a new request;
**one request in flight at a time** is the supported way.
Check in **AWS console** (screenshot): `example-app-sg` now has exactly one inbound rule, TCP 443 from `10.20.0.0/16`; the instance is unchanged.
Check in **ServiceNow**: `u_ig_state` = `closed`, work notes "The change was applied...", "Verified 6 checks...", "Resolved. Closing the ticket."
Check on **GitHub**: the pull request is merged; the status stays success.
**Now `unset ALLOW_AWS_APPLY` again** and confirm `.env` says `false`.

## 10. Optional negative runs (not yet run live)

- A request the model words differently: with `--agent ollama` the intent may differ from the form. The portal then never opens a pull request.
- A comment after the approval (as the requester) voids it: run `advance` again; the check is blocked with an approval code and the pull request gets a failure status.
- An edit to the pull request file after the check, then merge: `sync` refuses (`MERGED_CONTENT_DIFFERS`).

## 11. Clean up

```
.venv/bin/python -m portal.apply_aws ec2-cleanup                                  # dry run: lists exactly what it would remove
.venv/bin/python -m portal.apply_aws ec2-cleanup --apply                          # terminates the instance, then the group, profile, role (does not need ALLOW_AWS_APPLY)
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py cleanup-ticket $RITM          # dry run
PYTHONPATH=. .venv/bin/python tools/e2e_live_pipeline.py cleanup-ticket $RITM --apply  # deletes THIS ticket only
rm -rf data/aws_work/ec2                                                          # the local state and plan files of the torn-down stack
```

`ec2-cleanup` removes only what carries `intentguard-demo=true` in an allowed VPC (and roles and profiles under `/intentguard-demo/`);
`terraform destroy` is not an allowed command here. The pull request and its branch are closed and deleted by a person on GitHub
(the portal never deletes). Never run `python -m servicenow.live cleanup`: it deletes every `[IG-TEST]` ticket.
Remove `data/aws_work/ec2` after a teardown: its state still lists the destroyed resources, and the next baseline must start clean.

## Tickets that exist on the PDI

- **RITM0010021** exists on the PDI and is yours. Clean it with `tools/e2e_live_pipeline.py cleanup-ticket RITM0010021` (dry run first, then `--apply`) and nothing else.
  Never use `servicenow.live cleanup`: it deletes every `[IG-TEST]` ticket.
- A ticket from the first, pasted run (RITM0010020) may also exist; check with `next RITM0010020` and clean it the same way if you do not need it.

## What is not verified

- **Not yet run live:** the baseline apply, the pull request, the real plan from it, the commit status, the apply, the verify step, the close.
- The AMI lookup through the public SSM parameter, SSM connectivity of the instance (it has no outbound rule and no NAT or VPC endpoint:
  Session Manager will not reach it until you add one), and the free-tier cost.
- Whether real AWS plans a rule add without an extra attribute change on the instance (LocalStack does not: see step 7).
- Resize and tagging requests are matched and guarded but **not wired** into this flow: the request writer refuses them.
- State and the list of applied request files live in `data/aws_work/ec2/` on the portal host. If they are lost, the next plan would remove the earlier
  rules and the gate would refuse it; recover by re-creating the stack, not by editing state.
