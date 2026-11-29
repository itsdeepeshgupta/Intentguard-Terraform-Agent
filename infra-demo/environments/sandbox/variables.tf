# Baseline inputs of the sandbox environment. They come from baseline.tfvars.json, which a PERSON writes once and applies once
# (see docs/EC2_STACK.md). A request never sets any of these except instance_type and tags, and it does so through its own
# request file (requests/<ticket>.tfvars.json), merged in requests_merge.tf.

variable "region" {
  description = "Set from the environment by IntentGuard (TF_VAR_region). Must match AWS_REGION."
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  type = string
}

variable "subnet_id" {
  type = string
}

variable "name" {
  type = string
}

variable "ami_id" {
  type    = string
  default = ""
}

variable "instance_type" {
  description = "The baseline instance type. A request file may change it later."
  type        = string
  default     = "t3.micro"
}

variable "root_volume_size" {
  type    = number
  default = 8
}

variable "tags" {
  description = "The baseline tags. They go on every resource. A request file adds tags to the instance only, through its own tags key."
  type        = map(string)
}

variable "egress_rules" {
  description = "Baseline outbound rules (a request never changes them). Empty by default."
  type = map(object({
    port        = number
    protocol    = string
    cidr        = string
    description = optional(string, "")
  }))
  default = {}
}
