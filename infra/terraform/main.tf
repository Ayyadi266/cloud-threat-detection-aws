# Cloud target lab for the PFA.
#
# Deliberately weak configuration, for detection practice only:
#   - SSH open to a CIDR (set in tfvars) and password auth left enabled by Ansible
#   - an IAM user with over-broad permissions (privilege escalation target)
#   - a storage bucket with a public-read policy (exposure scenario)
#   - a host with an unpatched container runtime (container escape scenario)
#
# Never deploy this in an account that holds real data.

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "lab-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "lab-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = { Name = "lab-public-subnet" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "lab-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "hosts" {
  name        = "lab-hosts"
  description = "Lab hosts: SSH from admin CIDR, all egress"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH from admin CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_admin_cidr]
  }

  ingress {
    description = "HTTP to the vulnerable web app"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.allowed_admin_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "lab-hosts-sg" }
}

# ---------------------------------------------------------------------------
# Compute: two hosts, one runs a single-node Kubernetes (k3s) for container scenarios
# ---------------------------------------------------------------------------

resource "aws_instance" "web" {
  lifecycle {
    ignore_changes = [ami]
  }

  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.hosts.id]
  key_name               = var.ssh_key_name
  iam_instance_profile   = aws_iam_instance_profile.web.name

  metadata_options {
    http_tokens = "optional" # IMDSv1 allowed on purpose: credential-theft scenario
  }

  tags = { Name = "lab-web", Role = "web" }
}

resource "aws_instance" "k8s" {
  lifecycle {
    ignore_changes = [ami]
  }

  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.k8s_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.hosts.id]
  key_name               = var.ssh_key_name

  user_data = <<-EOT
    #!/bin/bash
    set -euo pipefail
    # Single-node k3s, installed for container-runtime scenarios (Falco, escape tests).
    curl -sfL https://get.k3s.io | sh -s - --write-kubeconfig-mode 644
  EOT

  tags = { Name = "lab-k8s", Role = "container" }
}

resource "aws_iam_role" "web" {
  name = "lab-web-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Over-broad on purpose: lets the web host read every bucket. Privilege escalation target.
resource "aws_iam_role_policy" "web_overbroad" {
  name = "lab-web-overbroad"
  role = aws_iam_role.web.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "iam:List*", "iam:Get*"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_instance_profile" "web" {
  name = "lab-web-profile"
  role = aws_iam_role.web.name
}

# ---------------------------------------------------------------------------
# Storage: bucket with public read (exposure scenario)
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "data" {
  bucket        = "lab-data-${random_id.suffix.hex}"
  force_destroy = true # lab only: lets terraform destroy empty the bucket

  tags = { Name = "lab-data" }
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "data_public_read" {
  bucket     = aws_s3_bucket.data.id
  depends_on = [aws_s3_bucket_public_access_block.data]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject"]
      Resource  = ["${aws_s3_bucket.data.arn}/*"]
    }]
  })
}

# ---------------------------------------------------------------------------
# Logging sources: CloudTrail, VPC Flow Logs, GuardDuty
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "trail" {
  bucket        = "lab-trail-${random_id.suffix.hex}"
  force_destroy = true

  tags = { Name = "lab-cloudtrail-logs" }
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "trail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }

  statement {
    sid       = "AWSCloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = data.aws_iam_policy_document.trail_bucket.json
}

resource "aws_cloudtrail" "lab" {
  name                          = "lab-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  # S3 object-level events are off by default; rule cloud-08 needs them.
  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.data.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.trail]
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  name              = "/lab/vpc-flow"
  retention_in_days = 14
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flow" {
  name               = "lab-vpc-flow-role"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

resource "aws_iam_role_policy" "flow" {
  name = "lab-vpc-flow-policy"
  role = aws_iam_role.flow.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "*"
    }]
  })
}

resource "aws_flow_log" "vpc" {
  vpc_id          = aws_vpc.lab.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flow.arn
  log_destination = aws_cloudwatch_log_group.vpc_flow.arn
}

resource "aws_guardduty_detector" "lab" {
  count  = var.enable_guardduty ? 1 : 0
  enable = true
}

# ---------------------------------------------------------------------------
# Vulnerable IAM user with long-lived access key (credential theft scenario)
# ---------------------------------------------------------------------------

resource "aws_iam_user" "dev" {
  name = "lab-dev-user"
}

resource "aws_iam_user_policy_attachment" "dev_power" {
  user       = aws_iam_user.dev.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess" # over-privileged on purpose
}

# Guard rail: the lab user stays over-privileged inside the lab, but can never act
# on EC2 instances that do not belong to this project.
resource "aws_iam_user_policy" "dev_guard" {
  name = "lab-dev-guard"
  user = aws_iam_user.dev.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyNonLabInstances"
      Effect = "Deny"
      Action = [
        "ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances",
        "ec2:RebootInstances", "ec2:ModifyInstanceAttribute", "ec2-instance-connect:*",
        "ssm:SendCommand", "ssm:StartSession"
      ]
      Resource  = "arn:aws:ec2:*:*:instance/*"
      Condition = { StringNotEquals = { "aws:ResourceTag/Project" = "cloud-threat-detection" } }
    }]
  })
}

resource "aws_iam_access_key" "dev" {
  user = aws_iam_user.dev.name
}

# ---------------------------------------------------------------------------
# Cost guard
# ---------------------------------------------------------------------------

resource "aws_budgets_budget" "monthly" {
  name         = "lab-monthly-budget"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
