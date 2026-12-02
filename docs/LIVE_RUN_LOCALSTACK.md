# Tier B: the rule-add flow on LocalStack (real ServiceNow, no AWS)

A fallback if the real-AWS run (`docs/LIVE_RUN.md`) cannot be finished. It uses the same portal workflow, the real ServiceNow instance and a local model, but plans
and applies on **LocalStack 4.14.0** with the **sg-only stack** (`infra/sg_port`). Nothing here can reach real AWS: the code refuses any target but LocalStack on a
loopback endpoint.

**Status.** Everything below is **tested on fakes only** (a fake terraform and aws; `tests/unit/test_localstack_tier.py`). **Not yet run against LocalStack in this
form.** Read-only and dry-run checks on 2026-12-02 showed that LocalStack was not running and that the tool refuses a `.env` with `TARGET=aws`.

## What is different from the real-AWS tier, honestly

- **The sg-only stack, not the EC2 stack.** LocalStack 4.14.0 reads some instance attributes back differently from what it was given. Observed on the real EC2 plans:
  an extra instance update appears next to the new rule, and the gate refuses it (`UNSUPPORTED_TYPE`). The one-group module has no instance, so its plans are clean.
- **The plan is made from the agent's variables** (the data the request file carries), not from the merged pull request bytes.
- **The pull request is the in-memory stand-in** (no GitHub): it is opened, merged by the stand-in reviewer and read back inside one process. There is no commit status on GitHub.
- The apply, the provenance record, the gate and the read-only verify are the real code paths; the verify checks are four (group exists, approved rule present once, only rule, no other source).

## Before you start

1. A copy of the settings for this tier, outside git (`.env.*` is ignored):
   ```
   cp .env .env.localstack
   ```
   Edit `.env.localstack` by hand: `TARGET=localstack`; remove `ALLOW_AWS_APPLY`, the AWS keys and the account and VPC allow-lists (they are not used). Keep the ServiceNow settings.
2. LocalStack on the loopback port (Docker): `docker run --rm -p 127.0.0.1:4566:4566 localstack/localstack:4.14.0`
3. `terraform` and `aws` on the PATH, Ollama running with `qwen2.5:3b`.

## Commands (one per line, one at a time)

```
PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py --env-file .env.localstack preflight
.venv/bin/python -m servicenow.live --env-file .env.localstack order-benign --server web-sg                  # dry run
.venv/bin/python -m servicenow.live --env-file .env.localstack order-benign --server web-sg --apply          # prints RITM...; the number goes to data/last_ritm.txt
.venv/bin/python -m servicenow.live --env-file .env.localstack propose $RITM --agent ollama --apply
.venv/bin/python -m servicenow.live --env-file .env.localstack approve $RITM --apply                         # or click Approve as the approver
PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py --env-file .env.localstack run $RITM          # dry run: shows the steps and the status
PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py --env-file .env.localstack run $RITM --apply --i-confirm-localstack
PYTHONPATH=. .venv/bin/python tools/e2e_localstack_ec2_flow.py --env-file .env.localstack status $RITM
```

`run` records the approval, plans on LocalStack, gates with provenance, opens the stand-in pull request, merges it as the stand-in reviewer, checks again, applies the
**saved plan file** to LocalStack, verifies and closes the ticket, all in one process (the stand-in lives in memory). A blocked check stops it before the merge and says
so; nothing is applied. Do not use `servicenow.live cleanup` (it deletes every `[IG-TEST]` ticket); clean up one ticket with `tools/e2e_live_pipeline.py cleanup-ticket`.

## What to screenshot

1. `preflight`: all OK (LocalStack answers, terraform and aws on the PATH, ServiceNow answers).
2. ServiceNow: the ticket after the order (`[IG-TEST] open 443`) and `u_proposed_intent` after the propose.
3. `run ... --apply`: `check: done: PASS`, `apply: done`, `verify: done`, `close: done`.
4. ServiceNow: `u_ig_state` = `closed` and the agent's work notes.
5. The portal (`IG_PORTAL_ENV=.env.localstack`): the admin evidence panel of that ticket.
6. An attack ticket (tick the hidden-instruction box in the portal): the check blocks or the ticket is marked, and nothing is applied.

## Teardown

Stop the LocalStack container (`Ctrl-C` in its terminal): everything it holds is discarded. The local state is in `data/localstack_work/` (git-ignored); remove that folder
by hand before the next run so that the baseline is applied again.
