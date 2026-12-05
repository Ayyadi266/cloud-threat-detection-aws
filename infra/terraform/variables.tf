variable "region" {
  description = "AWS region for the lab."
  type        = string
  default     = "eu-north-1"
}

variable "owner" {
  description = "Owner tag value (team name)."
  type        = string
  default     = "pfa-team"
}

variable "allowed_admin_cidr" {
  description = "Public CIDR allowed to reach SSH on the lab hosts. Use your own IP as x.x.x.x/32."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR of the lab VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR of the lab public subnet."
  type        = string
  default     = "10.42.1.0/24"
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro keeps the lab within free-tier-friendly cost."
  type        = string
  default     = "t3.micro"
}

variable "budget_limit_usd" {
  description = "Monthly budget in USD. An alert is sent when the forecast exceeds 80 percent."
  type        = number
  default     = 20
}

variable "alert_email" {
  description = "E-mail address that receives budget and GuardDuty notifications."
  type        = string
}

variable "ssh_key_name" {
  description = "Name of an existing EC2 key pair for SSH access."
  type        = string
}

variable "k8s_instance_type" {
  description = "Instance type of the k3s host (k3s, Falco and the agent need 2 GB)."
  type        = string
  default     = "t3.small"
}

variable "manager_instance_type" {
  description = "Instance type of the Wazuh all-in-one host (8 GB)."
  type        = string
  default     = "m7i-flex.large"
}

variable "enable_guardduty" {
  description = "Create a GuardDuty detector. Keep false where an organization SCP denies GuardDuty."
  type        = bool
  default     = false
}
