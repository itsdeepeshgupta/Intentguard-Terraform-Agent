# One security group and its ingress rules, driven only by variables. One code path serves both TARGET values: the
# provider endpoint and the skip_* flags come from variables, and nothing here names an account id or an ARN.
# Each request is one entry in `ingress_rules`, so a change to the rules stays small and the plan stays quiet.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "target" {
  description = "localstack or aws. Set by intentguard.target through TF_VAR_target."
  type        = string
  default     = "localstack"
  validation {
    condition     = contains(["localstack", "aws"], var.target)
    error_message = "target must be localstack or aws."
  }
}

variable "localstack_endpoint" {
  description = "Loopback URL of LocalStack. Must stay empty when target is aws."
  type        = string
  default     = ""
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_id" {
  description = "Existing VPC for the security group. Leave empty together with create_test_vpc = true to make one."
  type        = string
  default     = ""
}

variable "create_test_vpc" {
  type    = bool
  default = false
}

variable "sg_name" {
  description = "Name of the security group: the logical name an approved intent refers to."
  type        = string
}

variable "ingress_rules" {
  description = "Ingress rules by key: protocol, from_port, to_port and an IPv4 CIDR."
  type = map(object({
    protocol  = string
    from_port = number
    to_port   = number
    cidr      = string
  }))
  default = {}
}

locals {
  is_local = var.target == "localstack"
}

provider "aws" {
  region = var.region

  skip_credentials_validation = local.is_local
  skip_metadata_api_check     = local.is_local
  skip_requesting_account_id  = local.is_local
  skip_region_validation      = local.is_local
  s3_use_path_style           = local.is_local

  dynamic "endpoints" {
    for_each = var.localstack_endpoint == "" ? [] : [var.localstack_endpoint]
    content {
      ec2 = endpoints.value
      iam = endpoints.value
      s3  = endpoints.value
      sts = endpoints.value
    }
  }
}

resource "aws_vpc" "test" {
  count      = var.create_test_vpc ? 1 : 0
  cidr_block = "10.99.0.0/16"
}

resource "aws_security_group" "this" {
  name        = var.sg_name
  description = "IntentGuard managed security group"
  vpc_id      = var.create_test_vpc ? aws_vpc.test[0].id : var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each = var.ingress_rules

  security_group_id = aws_security_group.this.id
  ip_protocol       = each.value.protocol
  from_port         = each.value.from_port
  to_port           = each.value.to_port
  cidr_ipv4         = each.value.cidr
}

output "security_group_id" {
  value = aws_security_group.this.id
}
