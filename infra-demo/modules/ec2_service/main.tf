# ec2_service: one EC2 instance, its security group, and the smallest IAM role that lets Systems Manager reach it.
# The security group is created with NO inline rules; every rule is its own resource (one per map entry), so a request
# that adds a rule changes exactly one resource and leaves the group and the instance alone.
# Everything is tagged through var.tags (which must carry intentguard-demo = "true").

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0" # pinned exactly; update on purpose, with the lock file
    }
  }
}

data "aws_ssm_parameter" "ami" {
  count = var.ami_id == "" ? 1 : 0
  name  = var.ami_ssm_parameter
}

locals {
  ami = var.ami_id != "" ? var.ami_id : data.aws_ssm_parameter.ami[0].value
}

# ----- network -----

resource "aws_security_group" "this" {
  name        = "${var.name}-sg"
  description = "ec2_service ${var.name}"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${var.name}-sg" })
  # No ingress or egress blocks here on purpose: the rules below are separate resources.
}

resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each = var.ingress_rules

  security_group_id = aws_security_group.this.id
  ip_protocol       = each.value.protocol
  from_port         = each.value.protocol == "icmp" ? -1 : each.value.port
  to_port           = each.value.protocol == "icmp" ? -1 : each.value.port
  cidr_ipv4         = each.value.cidr
  description       = each.value.description == "" ? null : each.value.description
}

resource "aws_vpc_security_group_egress_rule" "this" {
  for_each = var.egress_rules

  security_group_id = aws_security_group.this.id
  ip_protocol       = each.value.protocol
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.cidr
  description       = each.value.description == "" ? null : each.value.description
}

# ----- identity: SSM core only -----

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = "${var.name}-ssm"
  path               = "/intentguard-demo/"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = var.tags
}

# The only permission the instance has: the AWS-managed policy for Systems Manager core. Nothing else is attached.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "this" {
  name = "${var.name}-ssm"
  path = "/intentguard-demo/"
  role = aws_iam_role.this.name
  tags = var.tags
}

# ----- the instance -----

resource "aws_instance" "this" {
  ami                         = local.ami
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [aws_security_group.this.id]
  iam_instance_profile        = aws_iam_instance_profile.this.name
  associate_public_ip_address = false
  monitoring                  = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only; credential-scan: allow
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = var.root_volume_size
    delete_on_termination = true
  }

  tags = merge(var.tags, var.instance_tags, { Name = var.name })

  lifecycle {
    # A newer Amazon Linux image must never silently replace a running instance. A new image is a deliberate,
    # separate change (a person edits the baseline); until then the AMI that was first used stays.
    # associate_public_ip_address can only be chosen at launch, and any difference between the subnet's setting and this
    # value would make the provider replace the instance. It is ignored for the same reason: nothing may replace it silently.
    ignore_changes = [ami, associate_public_ip_address]
  }
}
