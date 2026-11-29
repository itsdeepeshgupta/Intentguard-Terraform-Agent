# How request files merge into ONE set of rules and settings, without removing earlier ones.
#
# Every file requests/<ticket>.tfvars.json is read, in file-name order (sorted). A request file may contain only these keys:
#   ingress_rules  a map  { "<rule id>" = { port, protocol, cidr, description } }   -> ADDED to the rules of all other files
#   instance_type  a string                                                       -> the LAST file that sets it wins
#   tags           a map of strings                                               -> extra tags of the INSTANCE only, LAST wins per key
# Any other key, and a rule id used by two files, fails the plan (see the output precondition below). Terraform's own -var-file
# would REPLACE a whole map; reading the files here is what keeps earlier rules in place.
#
# Request files are never deleted: deleting one would remove its rule from the plan, which IntentGuard refuses as a destroy.

locals {
  request_dir          = "${path.module}/requests"
  request_files        = sort(tolist(fileset(local.request_dir, "*.tfvars.json")))
  requests             = [for f in local.request_files : jsondecode(file("${local.request_dir}/${f}"))]
  allowed_request_keys = ["ingress_rules", "instance_type", "tags"]

  rule_maps     = [for r in local.requests : lookup(r, "ingress_rules", {})]
  all_rule_ids  = flatten([for m in local.rule_maps : keys(m)])
  ingress_rules = merge(local.rule_maps...)

  type_requests = [for r in local.requests : r.instance_type if contains(keys(r), "instance_type")]
  instance_type = length(local.type_requests) > 0 ? local.type_requests[length(local.type_requests) - 1] : var.instance_type

  tag_maps      = [for r in local.requests : lookup(r, "tags", {})]
  instance_tags = merge(local.tag_maps...)

  # What the plan is built from (read by the output below and by the tests).
  effective = {
    instance_type = local.instance_type
    instance_tags = local.instance_tags
    ingress_rules = local.ingress_rules
  }
}

output "request_files_checked" {
  description = "How many request files were merged. The preconditions fail the plan on an unknown key or a repeated rule id."
  value       = length(local.request_files)

  precondition {
    condition     = alltrue([for r in local.requests : length(setsubtract(keys(r), local.allowed_request_keys)) == 0])
    error_message = "a request file has a key other than ingress_rules, instance_type or tags."
  }
  precondition {
    condition     = length(local.all_rule_ids) == length(distinct(local.all_rule_ids))
    error_message = "two request files use the same rule id."
  }
}
