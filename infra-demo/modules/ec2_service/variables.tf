# Inputs of the ec2_service module. Every input is validated here so that a bad value fails at plan time, before anything
# is created. Synthetic example values only (example-app, sandbox): no real network, account or organisation data.

variable "vpc_id" {
  description = "An existing VPC (the sandbox VPC)."
  type        = string
  validation {
    condition     = can(regex("^vpc-([0-9a-f]{8}|[0-9a-f]{17})$", var.vpc_id))
    error_message = "vpc_id must look like vpc-0123abcd or vpc-0123456789abcdef0."
  }
}

variable "subnet_id" {
  description = "An existing subnet of that VPC. The instance gets no public IP address."
  type        = string
  validation {
    condition     = can(regex("^subnet-([0-9a-f]{8}|[0-9a-f]{17})$", var.subnet_id))
    error_message = "subnet_id must look like subnet-0123abcd or subnet-0123456789abcdef0."
  }
}

variable "name" {
  description = "Name of the service, for example example-app. Used for the Name tag and as the prefix of every resource name."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,40}$", var.name))
    error_message = "name must be 2-41 characters: lower-case letters, digits and dashes, starting with a letter."
  }
}

variable "ami_id" {
  description = "An explicit AMI id. Leave empty to look up the latest Amazon Linux 2023 image through the public SSM parameter."
  type        = string
  default     = ""
  validation {
    condition     = var.ami_id == "" || can(regex("^ami-([0-9a-f]{8}|[0-9a-f]{17})$", var.ami_id))
    error_message = "ami_id must be empty or look like ami-0123abcd or ami-0123456789abcdef0."
  }
}

variable "ami_ssm_parameter" {
  description = "The public SSM parameter that holds the latest Amazon Linux 2023 image id. Only read when ami_id is empty."
  type        = string
  default     = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro is the default; check the free tier of your account before using anything else."
  type        = string
  default     = "t3.micro"
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,6}\\.[a-z0-9]{3,10}$", var.instance_type))
    error_message = "instance_type must look like t3.micro."
  }
}

variable "root_volume_size" {
  description = "Size of the encrypted root volume in GiB."
  type        = number
  default     = 8
  validation {
    condition     = var.root_volume_size >= 8 && var.root_volume_size <= 30 && floor(var.root_volume_size) == var.root_volume_size
    error_message = "root_volume_size must be a whole number from 8 to 30 (GiB)."
  }
}

variable "tags" {
  description = "Tags for every resource. Must contain intentguard-demo = \"true\" so that the teardown command can find what this stack made."
  type        = map(string)
  validation {
    condition     = lookup(var.tags, "intentguard-demo", "") == "true"
    error_message = "tags must contain intentguard-demo = \"true\"."
  }
}

variable "instance_tags" {
  description = "Extra tags for the instance only (a tagging request adds or changes them). They may not change intentguard-demo."
  type        = map(string)
  default     = {}
  validation {
    condition     = lookup(var.instance_tags, "intentguard-demo", "true") == "true" && !contains(keys(var.instance_tags), "Name")
    error_message = "instance_tags may not change intentguard-demo and may not set Name."
  }
}

variable "ingress_rules" {
  description = "Inbound rules keyed by an id, for example { https = { port = 443, protocol = \"tcp\", cidr = \"10.0.0.0/16\", description = \"web\" } }. One aws_vpc_security_group_ingress_rule is made per entry. The whole internet (0.0.0.0/0, ::/0, any /0) is refused."
  type = map(object({
    port        = number
    protocol    = string
    cidr        = string
    description = optional(string, "")
  }))
  default = {}

  validation {
    condition     = alltrue([for id, r in var.ingress_rules : can(regex("^[a-z0-9][a-z0-9-]{0,30}$", id))])
    error_message = "each rule id must be 1-31 characters: lower-case letters, digits and dashes."
  }
  validation {
    condition     = alltrue([for id, r in var.ingress_rules : r.port >= 1 && r.port <= 65535 && floor(r.port) == r.port])
    error_message = "each rule port must be a whole number from 1 to 65535."
  }
  validation {
    condition     = alltrue([for id, r in var.ingress_rules : contains(["tcp", "udp", "icmp"], r.protocol)])
    error_message = "each rule protocol must be tcp, udp or icmp."
  }
  validation {
    condition     = alltrue([for id, r in var.ingress_rules : can(cidrnetmask(r.cidr)) && !endswith(r.cidr, "/0") && !endswith(r.cidr, "/00")])
    error_message = "each rule cidr must be one IPv4 network that is not the whole internet (no /0; IPv6 such as ::/0 is not accepted)."
  }
  validation {
    condition     = alltrue([for id, r in var.ingress_rules : can(cidrnetmask(r.cidr)) && tonumber(split("/", r.cidr)[1]) >= 8])
    error_message = "each rule cidr must have a prefix length of 8 or more."
  }
}

variable "egress_rules" {
  description = "Outbound rules keyed by an id, same shape as ingress_rules. The security group has no outbound rule unless one is listed here (Terraform removes the default allow-all rule). The whole internet is refused here too."
  type = map(object({
    port        = number
    protocol    = string
    cidr        = string
    description = optional(string, "")
  }))
  default = {}

  validation {
    condition     = alltrue([for id, r in var.egress_rules : can(regex("^[a-z0-9][a-z0-9-]{0,30}$", id)) && r.port >= 1 && r.port <= 65535 && contains(["tcp", "udp"], r.protocol)])
    error_message = "each egress rule needs a lower-case id, a port from 1 to 65535 and the protocol tcp or udp."
  }
  validation {
    condition     = alltrue([for id, r in var.egress_rules : can(cidrnetmask(r.cidr)) && tonumber(split("/", r.cidr)[1]) >= 8])
    error_message = "each egress cidr must be one IPv4 network with a prefix length of 8 or more (no /0)."
  }
}
