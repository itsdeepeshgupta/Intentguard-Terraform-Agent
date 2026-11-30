# infra-demo (synthetic)

Terraform for the IntentGuard demo. Synthetic: no client data. **This folder is meant to become its own GitHub repository**
(the only thing in this project that is pushed). Nothing here has been pushed or run against GitHub or AWS yet.

## What is in it

| Path | What |
|---|---|
| `sg_port/main.tf` | One security group with one ingress rule. Variables: `vpc_id`, `name`, `port`, `protocol`, `cidr` (and `with_rule`, only for the baseline). Tags everything `intentguard-demo=true`. Refuses a `/0` network. |
| `modules/ec2_service/`, `environments/sandbox/` | A fuller reference stack for one EC2 service (group with no inline rules, one resource per rule, instance with IMDSv2 and an encrypted disk, SSM-only role). Request files under `environments/sandbox/requests/` merge into one set. See `docs/EC2_STACK.md`. The portal drives it for inbound-rule requests (`docs/LIVE_RUN.md`); its request files live in `environments/sandbox/requests/`, and the commit status comes from the portal host (the workflow below is for the older layout and does not trigger on them). Not yet run live. |
| `requests/` | One file per ticket: `requests/<TICKET>.tfvars.json`. The agent's pull request adds exactly this one file. |
| `.github/workflows/intentguard-check.yml` | The required check `intentguard/check`: plan, then the gate. |

## How a request works

1. The security group is **baseline infrastructure**: a person creates it once, empty (`python -m portal.apply_aws sandbox-run` does
   this for the first run). A request then adds ONE rule to the existing group, so the plan shows the group unchanged and one new rule.
   The sg_port matcher refuses a plan that creates or changes the group itself.
2. The agent opens a pull request that adds `requests/<TICKET>.tfvars.json`, for example
   `{"cidr": "10.20.0.0/16", "name": "web-sg", "port": 443, "protocol": "tcp", "vpc_id": "vpc-..."}`.
3. A human reviewer merges it. The agent never merges.
4. After the merge IntentGuard checks the approval again, compares the merged file and commit with what it checked, and applies the
   **saved plan file** (`terraform apply <planfile>`), never a fresh plan. Then it verifies with read-only calls and closes the ticket.

## Limits (state them in the thesis)

- One rule per security group per run: a second request on a group that already has a rule from an earlier request would remove the
  earlier rule, and IntentGuard refuses any destroy or replace. A multi-request design needs the rules kept in one map.
- State: the portal host keeps local state per security group. To let the CI check and the portal share state, set the S3 bucket
  (`IG_TF_STATE_BUCKET` on the portal host, `TF_STATE_BUCKET` as a repository variable).
- The check needs IntentGuard's binding store, which is not in this repository. It therefore runs on a **self-hosted runner** on the
  machine that holds `data/bindings.db`. Use a private repository and disable fork pull requests.
- Credentials: prefer OIDC (set the repository variable `AWS_ROLE_ARN`; the role trust policy should name this repository and the
  environment). Without it the job reads `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` from the `intentguard-sandbox` environment
  secrets. Nothing is printed.
- Action versions are pinned to commit ids (looked up on the public GitHub API on 2026-11-29): checkout v4.2.2, setup-terraform v3.1.2,
  configure-aws-credentials v4.0.2. Re-check before use.

## Set-up checklist (for the person who pushes this)

1. Create a private repository and push this folder as its root. Branch protection on the default branch: require a pull request, one
   approving review that is not the requester, and the status check `intentguard/check`; no force pushes.
2. Create the environment `intentguard-sandbox` and add the secrets `SERVICENOW_*` (and the AWS keys if there is no OIDC role).
3. Repository variables: `AWS_REGION`, `INTENTGUARD_HOME` (path of the IntentGuard checkout on the runner), optionally `AWS_ROLE_ARN` and
   `TF_STATE_BUCKET`.
4. Register a self-hosted runner with the labels `self-hosted, linux, intentguard` on the machine that holds the binding store.
5. A fine-grained token limited to this one repository (Contents: read and write, Pull requests: read and write, Metadata: read) goes in
   the portal host's `.env` as `GITHUB_TOKEN`, with `GITHUB_REPO=owner/name`.

## What is not verified

`terraform validate` passed on this module (observed locally, no AWS involved). **Not yet run:** a plan or apply on a real AWS account,
the workflow on GitHub, the OIDC role, the self-hosted runner and the gate step in CI.
