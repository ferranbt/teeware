# The TEE the tests run on when TEEWARE_TEE is set (see the README): one Confidential VM
# (TDX) on Google Cloud, reachable by SSH from one address, that deletes itself.
#
#   terraform apply -var project=... -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#   export TEEWARE_TEE="$(terraform output -raw host)"
#   terraform destroy ...

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0"
    }
  }
}

variable "project" {
  type = string
}

variable "zone" {
  type    = string
  default = "europe-west4-a"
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

variable "max_run_seconds" {
  type        = number
  default     = 3600
  description = "Google deletes the VM after this long, whatever happens here"
}

provider "google" {
  project = var.project
  zone    = var.zone
}

resource "google_compute_firewall" "ssh" {
  name          = "teeware-tee-ssh"
  network       = "default"
  source_ranges = [var.allowed_cidr]
  target_tags   = ["teeware-tee"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_instance" "tee" {
  name         = "teeware-tee"
  machine_type = "c3-standard-4"
  tags         = ["teeware-tee"]
  labels       = { env = "e2e-testing", type = "ephemeral-resource" }

  boot_disk {
    auto_delete = true
    initialize_params {
      image = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"
    }
  }

  network_interface {
    network = "default"
    access_config {}
  }

  metadata = {
    ssh-keys = "${var.ssh_user}:${trimspace(file(pathexpand(var.ssh_public_key_file)))}"
    # The kernel's TDX driver, for quotes through /sys/kernel/config/tsm.
    startup-script = "modprobe tdx_guest"
  }

  confidential_instance_config {
    confidential_instance_type = "TDX"
  }

  shielded_instance_config {
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  # A Confidential VM cannot be migrated.
  scheduling {
    on_host_maintenance         = "TERMINATE"
    automatic_restart           = false
    instance_termination_action = "DELETE"
    max_run_duration {
      seconds = var.max_run_seconds
    }
  }
}

output "host" {
  value = "${var.ssh_user}@${google_compute_instance.tee.network_interface[0].access_config[0].nat_ip}"
}
