output "instance_id" {
  description = "The EC2 instance id."
  value       = aws_instance.this.id
}

output "security_group_id" {
  description = "The security group id."
  value       = aws_security_group.this.id
}

output "security_group_name" {
  description = "The security group name (the name an approved request refers to)."
  value       = aws_security_group.this.name
}

output "role_name" {
  description = "The IAM role name (SSM core only)."
  value       = aws_iam_role.this.name
}

output "instance_profile_name" {
  description = "The instance profile name."
  value       = aws_iam_instance_profile.this.name
}
