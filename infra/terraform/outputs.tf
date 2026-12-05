output "web_public_ip" {
  description = "Public IP of the web host (SSH and HTTP from admin CIDR)."
  value       = aws_instance.web.public_ip
}

output "k8s_public_ip" {
  description = "Public IP of the container host (k3s)."
  value       = aws_instance.k8s.public_ip
}

output "data_bucket" {
  description = "Public-read bucket (exposure scenario)."
  value       = aws_s3_bucket.data.id
}

output "cloudtrail_bucket" {
  description = "Bucket that receives CloudTrail logs."
  value       = aws_s3_bucket.trail.id
}

output "flow_log_group" {
  description = "CloudWatch log group for VPC flow logs."
  value       = aws_cloudwatch_log_group.vpc_flow.name
}

output "dev_user" {
  description = "Over-privileged IAM user (credential theft scenario)."
  value       = aws_iam_user.dev.name
}

output "manager_public_ip" {
  description = "Public IP of the Wazuh host."
  value       = aws_instance.manager.public_ip
}

output "manager_private_ip" {
  description = "Private IP of the Wazuh host (agents connect here)."
  value       = aws_instance.manager.private_ip
}

output "dev_access_key_id" {
  value     = aws_iam_access_key.dev.id
  sensitive = true
}

output "dev_secret_access_key" {
  value     = aws_iam_access_key.dev.secret
  sensitive = true
}
