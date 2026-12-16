# A Confidential VM on Google Cloud with an NVIDIA H100, in a trust domain (TDX), that
# installs NVIDIA's driver by itself and is reachable by SSH from one address: what the tests
# of `teeware-nvml` are recorded on. It is a Spot VM, the only kind Google has of it but
# flex-start, and it deletes itself.
#
#   terraform apply -var project=... -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#   export TEEWARE_TEE="$(terraform output -raw host)"
#   terraform destroy ...
#
# The driver takes some ten minutes and two boots: /run/teeware-ready is there once it is
# in, and /var/log/teeware-gpu.log says how far it is.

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
  type        = string
  default     = "europe-west4-c"
  description = "europe-west4-c, us-central1-a or us-east5-a: where Google has them"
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
  name          = "teeware-gpu-ssh"
  network       = "default"
  source_ranges = [var.allowed_cidr]
  target_tags   = ["teeware-gpu"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_instance" "tee" {
  name         = "teeware-gpu"
  machine_type = "a3-highgpu-1g"
  tags         = ["teeware-gpu"]
  labels       = { env = "e2e-testing", type = "ephemeral-resource" }

  boot_disk {
    auto_delete = true
    interface   = "NVME"
    initialize_params {
      image = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2204-lts"
      size  = 50
      type  = "pd-balanced"
    }
  }

  network_interface {
    network  = "default"
    nic_type = "GVNIC"
    access_config {}
  }

  metadata = {
    ssh-keys       = "${var.ssh_user}:${trimspace(file(pathexpand(var.ssh_public_key_file)))}"
    startup-script = <<-EOT
      #!/bin/bash
      # What Google's guide to a Confidential VM with a GPU says to run, at each boot until
      # it is done: its installer of the driver boots the VM again and is to be run again.
      exec >> /var/log/teeware-gpu.log 2>&1
      set -ex
      date
      modprobe tdx_guest || true
      if [ ! -e /var/lib/teeware-driver ]; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update --yes
        apt-get install -y linux-headers-$(uname -r) build-essential libxml2 \
          libncurses5-dev pkg-config libvulkan1 gcc-12
        cd /root
        curl -sL -o cuda_installer.pyz \
          https://storage.googleapis.com/compute-gpu-installation-us/installer/latest/cuda_installer.pyz
        python3 cuda_installer.pyz install_driver
        # The GPU and the driver talk encrypted: the kernel's ciphers before the driver.
        echo "install nvidia /sbin/modprobe ecdsa_generic; /sbin/modprobe ecdh; /sbin/modprobe --ignore-install nvidia" \
          > /etc/modprobe.d/nvidia-lkca.conf
        update-initramfs -u
        sed -i "s/no-persistence-mode/uvm-persistence-mode/g" \
          /usr/lib/systemd/system/nvidia-persistenced.service
        systemctl daemon-reload
        touch /var/lib/teeware-driver
        reboot
        exit
      fi
      # After each boot the GPU takes work only once it is said to be trusted.
      until nvidia-smi conf-compute -f; do sleep 5; done
      nvidia-smi conf-compute -srs 1
      touch /run/teeware-ready
    EOT
  }

  confidential_instance_config {
    confidential_instance_type = "TDX"
  }

  shielded_instance_config {
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  scheduling {
    provisioning_model          = "SPOT"
    preemptible                 = true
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
