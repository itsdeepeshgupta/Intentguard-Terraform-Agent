# One security group with ONE ingress rule, driven only by the request file (infra-demo/requests/<ticket>.tfvars.json).
# The group is baseline infrastructure: a person creates it once (with_rule = false, see README), and a request then adds
# exactly one rule to the EXISTING group, so the sg_port matcher sees the group as a no-op and the rule as the only change.
# Nothing here names an account id or an ARN, and no rule can be opened
# to the whole internet: the cidr variable refuses a /0 network. Resources are tagged intentguard-demo=true so the
# cleanup command can find (and only ever remove) what this demo made.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "region" {
  description = "Set from the environment by IntentGuard (TF_VAR_region). Must match AWS_REGION."
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  description = "An existing VPC. IntentGuard refuses any VPC that is not on its allow-list."
  type        = string
  validation {
    condition     = can(regex("^vpc-([0-9a-f]{8}|[0-9a-f]{17})$", var.vpc_id))
    error_message = "vpc_id must look like vpc-0123abcd or vpc-0123456789abcdef0."
  }
}

variable "name" {
  description = "Name of the security group: the name the approved intent refers to."
  type        = string
  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{1,255}$", var.name)) && !startswith(var.name, "sg-")
    error_message = "name must be 1-255 of letters, digits, dot, dash, underscore, and must not start with sg-."
  }
}

variable "port" {
  type = number
  validation {
    condition     = var.port >= 1 && var.port <= 65535 && floor(var.port) == var.port
    error_message = "port must be a whole number from 1 to 65535."
  }
}

variable "protocol" {
  type = string
  validation {
    condition     = contains(["tcp", "udp"], var.protocol)
    error_message = "protocol must be tcp or udp."
  }
}

variable "with_rule" {
  description = "false only for the one-time baseline (the group with no rule). A request file never sets it."
  type        = bool
  default     = true
}

variable "cidr" {
  description = "One IPv4 network. A /0 (the whole internet) is refused here and again by IntentGuard."
  type        = string
  validation {
    condition     = can(cidrnetmask(var.cidr)) && tonumber(split("/", var.cidr)[1]) >= 8
    error_message = "cidr must be an IPv4 network with a prefix length of 8 or more."
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      "intentguard-demo" = "true"
      "managed-by"       = "intentguard-demo"
    }
  }
}

resource "aws_security_group" "this" {
  name        = var.name
  description = "IntentGuard demo security group"
  vpc_id      = var.vpc_id
}

# for_each over a one-entry map keeps the same address shape the sg_port matcher was written against.
resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each = var.with_rule ? { rule = { port = var.port, protocol = var.protocol, cidr = var.cidr } } : {}

  security_group_id = aws_security_group.this.id
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.cidr
}

output "security_group_id" {
  value = aws_security_group.this.id
}
