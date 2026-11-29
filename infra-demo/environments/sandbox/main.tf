# The sandbox environment: one ec2_service. The backend is left to the caller (pass -backend-config, or add a
# backend_override.tf next to this file); nothing here names a bucket, an account or a region-specific resource.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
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

module "ec2_service" {
  source = "../../modules/ec2_service"

  vpc_id           = var.vpc_id
  subnet_id        = var.subnet_id
  name             = var.name
  ami_id           = var.ami_id
  instance_type    = local.instance_type
  root_volume_size = var.root_volume_size
  tags             = var.tags
  instance_tags    = local.instance_tags
  ingress_rules    = local.ingress_rules
  egress_rules     = var.egress_rules
}

output "instance_id" {
  value = module.ec2_service.instance_id
}

output "security_group_name" {
  value = module.ec2_service.security_group_name
}
