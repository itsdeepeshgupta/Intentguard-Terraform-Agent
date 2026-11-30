# EC2 reference stack (infra-demo/modules/ec2_service)

A small, original Terraform stack for one EC2 service, written so that more request types can plug into it later. Synthetic: the
names are `example-app` and `sandbox`, and nothing in it names a real network, account or organisation.

Claims in this document are labelled **observed here** (something that was run in this workspace, and where), **tested on fakes only**
(a fake terraform or aws, or hand-edited plan JSON) or **not yet run live** (never run against a real AWS account).

## Layout

```
infra-demo/
  modules/ec2_service/            variables.tf  main.tf  outputs.tf
  environments/sandbox/           main.tf  variables.tf  requests_merge.tf  baseline.tfvars.json  .terraform.lock.hcl
                                  requests/<ticket>.tfvars.json        (the only files a request may change)
  sg_port/                        the earlier one-group module (kept)
intentguard/matchers/ec2_stack.py   rule-add, resize and tagging matchers
intentguard/aws_guard.py            what a request may change, and what the one-time baseline may create
portal/apply_aws.py                 ec2-baseline and ec2-cleanup commands
tests/fixtures/plans/ec2/           plan fixtures and MANIFEST.json (real LocalStack output or hand-edited, labelled)
```

**What the module makes:** one security group with no inline rules; one `aws_vpc_security_group_ingress_rule` per entry of the
`ingress_rules` map; optional egress rules; an IAM role trusted by EC2 only, with the AWS-managed SSM core policy as its only
attachment, and an instance profile for it (both under the IAM path `/intentguard-demo/`); one instance with IMDSv2 required, an
encrypted gp3 root volume, no public IP, and `ignore_changes` on `ami` and `associate_public_ip_address` so that nothing replaces it
silently. The AMI is `ami_id`, or, when that is empty, the latest Amazon Linux 2023 image from the public SSM parameter. Every resource carries
`intentguard-demo = "true"`. The provider is pinned exactly (`= 5.100.0`) and the lock file agrees.

**Input checks (Terraform validation blocks):** no `0.0.0.0/0`, `::/0` or any `/0` rule, and a prefix of at least 8; ports 1 to 65535;
protocol `tcp`, `udp` or `icmp`; instance type of the form `t3.micro`; root volume 8 to 30 GiB; the tag `intentguard-demo = "true"` is required
and cannot be changed through `instance_tags`.

## How a request changes the stack

1. **Baseline, once, by a person.** `baseline.tfvars.json` names the VPC, subnet, service name, instance type and tags. A person applies it
   once (see the commands below). This is the only place an instance is ever created.
2. **A request is one file.** `requests/<ticket>.tfvars.json` may contain only these keys:
   - `ingress_rules`: a map `{ "<id>": { "port": 443, "protocol": "tcp", "cidr": "10.20.0.0/16", "description": "web" } }`
   - `instance_type`: a string
   - `tags`: a map of strings, added to the instance only
3. **Merging.** `requests_merge.tf` reads every request file in file-name order and builds one set: rules are added to each other (an
   earlier request's rules stay), `instance_type` is the last file that sets it, `tags` merge per key with the last file winning. An unknown key,
   or a rule id used by two files, fails the plan. Terraform's own `-var-file` would replace a whole map, which is why the files are read in
   HCL instead.
4. **The three request types** and the plan each must produce:

   | Request | Approved item | The plan must contain exactly |
   |---|---|---|
   | Open a port | `sg_port` | one `aws_vpc_security_group_ingress_rule` create that equals the item; the group and instance unchanged |
   | Resize | `ec2_resize` | one `aws_instance` update, named by its `Name` tag, whose only changed attribute is `instance_type` from `from_type` to `to_type` |
   | Tag | `tagging` | one update of the named resource in which only `tags` and `tags_all` change, to exactly the approved tags, none removed |

5. **Request files are never deleted.** Deleting one removes its rule from the plan, which the guard refuses as a destroy.

## What is guarded

| Where | Rule |
|---|---|
| Matchers (`ec2_stack.py`) | exactly and only, per the table above; unknown types, actions or attributes block; reasons never carry plan values |
| `aws_guard.plan_problems` (every apply) | no destroy or replace; only the group, the ingress rule and `aws_instance`; **an instance is never created by a request**; `instance_type` must be on `ALLOWED_INSTANCE_TYPES` (default `t3.micro,t3.small`, in `.env.example`) and not unknown until apply; at most one new rule; no `/0` network anywhere; the group's VPC on `ALLOWED_VPC_IDS` |
| `aws_guard.authorize_apply` | the earlier chain: not an attack case, `TARGET=aws`, `ALLOW_AWS_APPLY` exactly `true`, the saved plan file, the account on `ALLOWED_AWS_ACCOUNT_IDS`, the gate with provenance, the matcher run again, the plan file hashed again; then a permit for that one file |
| `aws_guard.ec2_baseline_problems` (baseline only) | create only: exactly one group, instance, role, attachment and profile; instance type allowed; IMDSv2 required; root volume encrypted; role trusted by EC2 only; the attachment is the SSM core policy; everything tagged; VPC allowed; no inbound rule; no `/0` rule |
| `apply_aws ec2-baseline` | refuses a baseline file with an unknown key, a VPC off the list, an instance type off the list or no demo tag, before anything runs; empties the request folder first; applies only with `--apply --i-confirm-sandbox` and `ALLOW_AWS_APPLY=true`, through the permit |
| `apply_aws ec2-cleanup` | dry run unless `--apply`; touches only what is tagged `intentguard-demo=true` (instances and groups also in an allowed VPC; roles and profiles also under `/intentguard-demo/`); a role with an inline policy is left alone |

`terraform destroy` is not an allowed command anywhere in this project; the teardown therefore deletes by tag, as above.

## Cost notes

- Default instance `t3.micro`, 8 GiB gp3 root volume. Whether that is free for your account depends on the account's plan and age: check the
  current AWS pricing page and the account's free-tier status; this was not verified here.
- No public IP address and no NAT gateway are created. Systems Manager reaches the instance only if the subnet has a route to the SSM endpoints
  (a NAT gateway or VPC interface endpoints, which are billed by the hour). The stack creates neither, and by default has no outbound rule; add an
  `egress_rules` entry for the network of your endpoints in the baseline if you want SSM. **Not verified.**
- A stopped instance still bills for its volume. Run the teardown when you are done.
- A resize changes `instance_type` in place; AWS stops and restarts the instance for that (expected, not observed here).

## Commands for the baseline and the teardown (prepared, **not run**)

Prepare `.env` yourself (this project never reads or prints its values): `TARGET=aws`, `AWS_REGION`, `AWS_PROFILE` or the key pair,
`ALLOWED_AWS_ACCOUNT_IDS`, `ALLOWED_VPC_IDS`, and, only for the apply step, `ALLOW_AWS_APPLY=true`. Optionally `ALLOWED_INSTANCE_TYPES`.
Edit `infra-demo/environments/sandbox/baseline.tfvars.json`: the placeholder VPC and subnet there are refused until you replace them with your sandbox ones.

```
cd ~/terraform-agent/intentguard
.venv/bin/python -m portal.apply_aws ec2-cleanup                                  # 1. dry run: shows anything left from before (also checks the account)
.venv/bin/python -m portal.apply_aws ec2-baseline                                 # 2. plan only: prints "baseline plan checked ..." or the refusal codes
.venv/bin/python -m portal.apply_aws ec2-baseline --apply --i-confirm-sandbox     # 3. creates the baseline (needs ALLOW_AWS_APPLY=true)
.venv/bin/python -m portal.apply_aws ec2-cleanup                                  # 4. dry run of the teardown
.venv/bin/python -m portal.apply_aws ec2-cleanup --apply                          # 5. teardown: terminates the instance, deletes the group, profile and role
```

## Status

**Observed here (LocalStack 4.14.0 on this machine, terraform 1.17.2, AWS provider 5.100.0):**
- `terraform fmt` and `terraform validate` pass for the module and the environment.
- `tools/make_ec2_plan_fixtures.py` planned and applied the baseline and then planned nine request-shaped changes: these are the nine real fixtures.
- A request file with an unknown key makes `terraform plan` fail on the output precondition.
- The request-file merge was evaluated with `terraform console` (also run by the tests when terraform is installed).

**LocalStack differs from AWS in one way that mattered:** it reads `vpc_security_group_ids` back empty, so every real update plan also shows that
attribute changing. The matchers refuse such a plan (extra attribute), which the tests assert. The `*_clean` fixtures remove only that artifact by hand and
are labelled **hand-edited**: they are the shape expected from real AWS, **not observed there**. The `attack_*` fixtures are hand-edited too.
LocalStack also read back a public IP address for the instance, which made the provider plan a replacement; this is why `associate_public_ip_address`
is in `ignore_changes`.

**Tested on fakes only:** every guard, the matchers on all fixtures, the baseline and teardown commands (a fake terraform and aws).

**Not yet run live:** anything on real AWS: the baseline apply, an update plan, the resize, the teardown, the SSM parameter lookup of the image,
SSM connectivity, and whether a real update plan shows only the changed attributes.

**Not built:** the portal workflow and pull-request flow still use the earlier one-group module (`sg_port`); wiring this stack into them (a request writer for
the merged request files, the plan source for `environments/sandbox`, the verify step for instances and tags) is not done. State is local to the work folder
(`data/aws_work/ec2/`, git-ignored): if it is lost, the teardown still finds everything by tag.

## The live flow for a rule-add request

The portal (`portal/ec2_stack.py`, `portal/workflow.py`) drives this stack for **one request type: add one inbound rule**. Order: the pull
request is opened first with the one request file, the real plan is made from that file's bytes in the same work folder (and so with the same
state) as the baseline, the gate runs, and the commit status `intentguard/check` is posted on the pull request's head commit (reason codes
only). After a person merges, the merged file bytes and head commit are compared with what was checked, the gate runs again with the provenance
record, the saved plan file is applied through the permit, and the result is verified with read-only describe calls against the approved intent.
Run it with `docs/LIVE_RUN.md` and `tools/e2e_live_pipeline.py`. Tested on fakes only; **not yet run live**. Resize and tagging stay matched and
guarded but unwired (the request writer refuses them).
