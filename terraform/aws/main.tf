# The TEE the tests run on when TEEWARE_TEE is set (see the README), on AWS: one SEV-SNP
# VM with a NitroTPM, reachable by SSH from one address.
#
#   terraform apply -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#   export TEEWARE_TEE="$(terraform output -raw host)"
#   export TEEWARE_PLATFORM="$(terraform output -raw platform)"
#   terraform destroy ...
#
# The VM turns itself off an hour after it boots, and AWS deletes it when it does: its
# firewall rule and image stay until the destroy.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "region" {
  type        = string
  default     = "eu-west-1"
  description = "One where AWS has SEV-SNP: eu-west-1 or us-east-2"
}

variable "ssh_user" {
  type    = string
  default = "teeware"
}

variable "ssh_public_key_file" {
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
  description = "The public key that may log in"
}

variable "allowed_cidr" {
  type        = string
  description = "The addresses that may reach SSH, such as 203.0.113.7/32"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { env = "e2e-testing", type = "ephemeral-resource" }
  }
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

# No one publishes an Ubuntu with a NitroTPM: it is registered from a copy of Canonical's.
resource "aws_ami_copy" "ubuntu" {
  name              = "teeware-tee-ubuntu"
  source_ami_id     = data.aws_ami.ubuntu.id
  source_ami_region = var.region
}

resource "aws_ami" "tee" {
  name                = "teeware-tee"
  virtualization_type = "hvm"
  ena_support         = true
  boot_mode           = "uefi"
  tpm_support         = "v2.0"
  root_device_name    = aws_ami_copy.ubuntu.root_device_name
  ebs_block_device {
    device_name = aws_ami_copy.ubuntu.root_device_name
    snapshot_id = aws_ami_copy.ubuntu.root_snapshot_id
    volume_type = "gp3"
  }
}

resource "aws_security_group" "ssh" {
  name        = "teeware-tee-ssh"
  description = "SSH to the teeware test VM"

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = [var.allowed_cidr]
  }

  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "tee" {
  ami                    = aws_ami.tee.id
  instance_type          = "m6a.large"
  vpc_security_group_ids = [aws_security_group.ssh.id]
  tags                   = { Name = "teeware-tee" }

  cpu_options {
    amd_sev_snp = "enabled"
  }

  instance_initiated_shutdown_behavior = "terminate"
  user_data                            = <<-EOT
    #cloud-config
    users:
      - name: ${var.ssh_user}
        sudo: ALL=(ALL) NOPASSWD:ALL
        shell: /bin/bash
        ssh_authorized_keys:
          - ${trimspace(file(pathexpand(var.ssh_public_key_file)))}
    runcmd:
      - shutdown -h +60
  EOT
}

output "platform" {
  value = "aws-sev-snp"
}

output "host" {
  value = "${var.ssh_user}@${aws_instance.tee.public_ip}"
}
