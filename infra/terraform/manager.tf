# Wazuh all-in-one host (manager, indexer, dashboard).

resource "aws_security_group" "manager" {
  name        = "lab-wazuh"
  description = "Wazuh manager: admin access from admin CIDR, agents from the lab VPC"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH from admin CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_admin_cidr]
  }

  ingress {
    description = "Wazuh dashboard from admin CIDR"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.allowed_admin_cidr]
  }

  ingress {
    description = "Agent events and enrollment from the lab VPC"
    from_port   = 1514
    to_port     = 1515
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "lab-wazuh-sg" }
}

resource "aws_iam_role" "manager" {
  name = "lab-wazuh-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Read-only access to the CloudTrail bucket, nothing else.
resource "aws_iam_role_policy" "manager_trail_read" {
  name = "lab-wazuh-trail-read"
  role = aws_iam_role.manager.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket", "s3:GetBucketLocation"], Resource = aws_s3_bucket.trail.arn },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "${aws_s3_bucket.trail.arn}/*" }
    ]
  })
}

resource "aws_iam_instance_profile" "manager" {
  name = "lab-wazuh-profile"
  role = aws_iam_role.manager.name
}

resource "aws_instance" "manager" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.manager_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.manager.id]
  key_name               = var.ssh_key_name
  iam_instance_profile   = aws_iam_instance_profile.manager.name

  root_block_device {
    volume_size = 40
    volume_type = "gp3"
    encrypted   = true
  }

  metadata_options {
    http_tokens = "required"
  }

  lifecycle {
    ignore_changes = [ami]
  }

  tags = { Name = "lab-wazuh", Role = "siem" }
}
