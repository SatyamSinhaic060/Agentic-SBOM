terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-southeast-2"
}

data "aws_iam_instance_profile" "ssm_profile" {
  name = "Terraform"
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-6.1-x86_64"]
  }
}

variable "vpc_id" {
  type        = string
  description = "Target VPC ID (supply via tfvars or env)"
}

variable "subnet_id" {
  type        = string
  description = "Private subnet ID for SSM-managed host"
}

resource "aws_security_group" "ssm_only" {
  name        = "agentic-sbom-ssm-only"
  description = "No inbound ports; egress controlled at NACL/VPC level"
  vpc_id      = var.vpc_id

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "sbom_host" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = "t3.small"
  subnet_id                   = var.subnet_id
  iam_instance_profile        = data.aws_iam_instance_profile.ssm_profile.name
  vpc_security_group_ids      = [aws_security_group.ssm_only.id]
  associate_public_ip_address = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tags = {
    Name        = "agentic-sbom-host"
    AccessModel = "ssm-only"
    AuditLog    = "redacted-jsonl"
    Runtime     = "serverless-container"
  }
}

# Architecture notes (AGENTS.md):
# - Region: ap-southeast-2; no hardcoded credentials or account IDs.
# - Access: SSM Session Manager only via existing instance profile "Terraform".
#   No IAM role/profile creation, no SSH key_name, no inbound port 22 rules.
# - Runtime plane: non-root UID 10001, read-only rootfs, cap_drop ALL, no Docker socket.
# - Metadata: IMDSv2 required with hop limit 1 to block container metadata access.
# - Audit: structured redacted JSONL events (request_id, tenant_id, doc hashes, latency_ms).
