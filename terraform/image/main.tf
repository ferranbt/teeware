# A VM booted from the disk that `mkosi` makes of ../../image: one unified kernel image as
# its boot loader, and SSH as root for the key the disk was built with.
#
#   terraform apply -var project=<project> -var allowed_cidr=<your address>/32 \
#     -var archive=<disk.raw.tar.gz>
#
# The archive is the disk as Compute Engine takes it: a whole number of GiB, named
# disk.raw, in a tar of the old GNU format.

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

variable "tee" {
  type        = string
  default     = "TDX"
  description = "TDX or SEV_SNP"
}

variable "archive" {
  type        = string
  description = "The disk, as disk.raw.tar.gz"
}

variable "certificate" {
  type        = string
  default     = ""
  description = "With it Secure Boot is on, and trusts only this certificate (DER), which signed the disk's kernel image"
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

locals {
  labels = { env = "e2e-testing", type = "ephemeral-resource" }
}

resource "google_storage_bucket" "disk" {
  name                        = "${var.project}-teeware-image"
  location                    = "EU"
  uniform_bucket_level_access = true
  force_destroy               = true
  labels                      = local.labels
}

resource "google_storage_bucket_object" "disk" {
  bucket = google_storage_bucket.disk.name
  name   = "disk-${filemd5(var.archive)}.tar.gz"
  source = var.archive
}

resource "google_compute_image" "tee" {
  name   = "teeware-image-${substr(filemd5(var.archive), 0, 8)}${var.certificate == "" ? "" : "-signed"}"
  labels = local.labels
  raw_disk {
    source = "https://storage.googleapis.com/${google_storage_bucket.disk.name}/${google_storage_bucket_object.disk.name}"
  }
  dynamic "guest_os_features" {
    for_each = ["TDX_CAPABLE", "SEV_SNP_CAPABLE", "GVNIC", "UEFI_COMPATIBLE", "VIRTIO_SCSI_MULTIQUEUE"]
    content {
      type = guest_os_features.value
    }
  }
  # The one certificate is the platform key, the key exchange key and the allowed signer.
  dynamic "shielded_instance_initial_state" {
    for_each = var.certificate == "" ? [] : [filebase64(var.certificate)]
    content {
      pk {
        content   = shielded_instance_initial_state.value
        file_type = "X509"
      }
      keks {
        content   = shielded_instance_initial_state.value
        file_type = "X509"
      }
      dbs {
        content   = shielded_instance_initial_state.value
        file_type = "X509"
      }
    }
  }
}

resource "google_compute_firewall" "ssh" {
  name          = "teeware-image-ssh"
  network       = "default"
  source_ranges = [var.allowed_cidr]
  target_tags   = ["teeware-image"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_instance" "tee" {
  name             = "teeware-image"
  machine_type     = var.tee == "TDX" ? "c3-standard-4" : "n2d-standard-2"
  min_cpu_platform = var.tee == "TDX" ? null : "AMD Milan"
  tags             = ["teeware-image"]
  labels           = local.labels

  boot_disk {
    auto_delete = true
    initialize_params {
      image = google_compute_image.tee.self_link
    }
  }

  network_interface {
    network = "default"
    access_config {}
  }

  metadata = {
    serial-port-enable = "1"
  }

  confidential_instance_config {
    confidential_instance_type = var.tee
  }

  shielded_instance_config {
    enable_vtpm                 = true
    enable_secure_boot          = var.certificate != ""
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

output "platform" {
  value = var.tee == "TDX" ? "gcp-tdx" : "gcp-sev-snp"
}

output "host" {
  value = "root@${google_compute_instance.tee.network_interface[0].access_config[0].nat_ip}"
}
