# The TEE the tests run on when TEEWARE_TEE is set (see the README): one Confidential VM
# on Google Cloud, TDX or with -var tee=SEV_SNP, reachable by SSH from one address, that
# deletes itself.
#
#   terraform apply -var project=... -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#   export TEEWARE_TEE="$(terraform output -raw host)"
#   export TEEWARE_PLATFORM="$(terraform output -raw platform)"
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

variable "tee" {
  type        = string
  default     = "TDX"
  description = "TDX or SEV_SNP"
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
  name             = "teeware-tee"
  machine_type     = var.tee == "TDX" ? "c3-standard-4" : "n2d-standard-2"
  min_cpu_platform = var.tee == "TDX" ? null : "AMD Milan"
  tags             = ["teeware-tee"]
  labels           = { env = "e2e-testing", type = "ephemeral-resource" }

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
<<<<<<< Updated upstream
    ssh-keys = "${var.ssh_user}:${trimspace(file(pathexpand(var.ssh_public_key_file)))}"
    # The kernel's TDX driver, for quotes through /sys/kernel/config/tsm.
    startup-script = "modprobe tdx_guest"
=======
    ssh-keys       = "${var.ssh_user}:${trimspace(file(pathexpand(var.ssh_public_key_file)))}"
    startup-script = <<-EOT
      #!/bin/bash
      # The kernel's driver of the TEE, for reports through /sys/kernel/config/tsm.
      modprobe tdx_guest || modprobe sev-guest
      # On the first boot: make a unified kernel image of the running kernel and boot again
      # from it, so that what systemd-stub measures is there to test. The tests need this
      # second boot, which takes a couple of minutes to come.
      uki=/boot/efi/EFI/Linux/teeware.efi
      if [ ! -e $uki ]; then
        # Without a boot again if a step fails: it would be at every boot.
        set -e
        mkdir -p $(dirname $uki)
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y systemd-ukify systemd-boot-efi
        ukify build --linux=/boot/vmlinuz-$(uname -r) --output=$uki \
          --cmdline="$(sed 's/^BOOT_IMAGE=[^ ]* //' /proc/cmdline)"
        disk=/dev/$(lsblk -no PKNAME $(findmnt -no SOURCE /boot/efi))
        efibootmgr --create --disk $disk --part 15 --label teeware-uki \
          --loader '\EFI\Linux\teeware.efi'
        reboot
      fi
    EOT
>>>>>>> Stashed changes
  }

  confidential_instance_config {
    confidential_instance_type = var.tee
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

output "platform" {
  value = var.tee == "TDX" ? "gcp-tdx" : "gcp-sev-snp"
}

output "host" {
  value = "${var.ssh_user}@${google_compute_instance.tee.network_interface[0].access_config[0].nat_ip}"
}
