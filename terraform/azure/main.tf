# The TEE the tests run on when TEEWARE_TEE is set (see the README), on Azure: one
# confidential VM, SEV-SNP or with -var tee=TDX, reachable by SSH from one address.
#
#   terraform apply -var subscription=... -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#   export TEEWARE_TEE="$(terraform output -raw host)"
#   export TEEWARE_PLATFORM="$(terraform output -raw platform)"
#   terraform destroy ...
#
# Azure does not delete a VM after a time. This one is stopped an hour after it is made,
# which ends what it costs to run: its disk and address stay until the destroy.

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.0"
    }
  }
}

variable "subscription" {
  type = string
}

variable "tee" {
  type        = string
  default     = "SEV_SNP"
  description = "SEV_SNP or TDX"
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

locals {
  # Where a free subscription has quota for each.
  location = var.tee == "TDX" ? "westus" : "eastus"
  size     = var.tee == "TDX" ? "Standard_DC2es_v6" : "Standard_DC2as_v5"
}

provider "azurerm" {
  subscription_id = var.subscription
  # The shutdown schedule's.
  resource_providers_to_register = ["Microsoft.DevTestLab"]
  features {}
}

resource "azurerm_resource_group" "tee" {
  name     = "teeware-tee"
  location = local.location
}

resource "azurerm_virtual_network" "tee" {
  name                = "teeware-tee"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  address_space       = ["10.0.0.0/24"]
}

resource "azurerm_subnet" "tee" {
  name                 = "teeware-tee"
  resource_group_name  = azurerm_resource_group.tee.name
  virtual_network_name = azurerm_virtual_network.tee.name
  address_prefixes     = ["10.0.0.0/24"]
}

resource "azurerm_public_ip" "tee" {
  name                = "teeware-tee"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  allocation_method   = "Static"
}

resource "azurerm_network_security_group" "ssh" {
  name                = "teeware-tee-ssh"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location

  security_rule {
    name                       = "ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = var.allowed_cidr
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "22"
  }
}

resource "azurerm_network_interface" "tee" {
  name                = "teeware-tee"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location

  ip_configuration {
    name                          = "teeware-tee"
    subnet_id                     = azurerm_subnet.tee.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.tee.id
  }
}

resource "azurerm_network_interface_security_group_association" "ssh" {
  network_interface_id      = azurerm_network_interface.tee.id
  network_security_group_id = azurerm_network_security_group.ssh.id
}

resource "azurerm_linux_virtual_machine" "tee" {
  name                  = "teeware-tee"
  resource_group_name   = azurerm_resource_group.tee.name
  location              = azurerm_resource_group.tee.location
  size                  = local.size
  network_interface_ids = [azurerm_network_interface.tee.id]
  tags                  = { env = "e2e-testing", type = "ephemeral-resource" }

  admin_username = var.ssh_user
  admin_ssh_key {
    username   = var.ssh_user
    public_key = trimspace(file(pathexpand(var.ssh_public_key_file)))
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "cvm"
    version   = "latest"
  }

  # What makes it a confidential VM, with its vTPM.
  vtpm_enabled        = true
  secure_boot_enabled = true
  os_disk {
    caching                  = "ReadWrite"
    storage_account_type     = "StandardSSD_LRS"
    security_encryption_type = "VMGuestStateOnly"
  }
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "tee" {
  virtual_machine_id    = azurerm_linux_virtual_machine.tee.id
  location              = azurerm_resource_group.tee.location
  enabled               = true
  timezone              = "UTC"
  daily_recurrence_time = formatdate("hhmm", timeadd(timestamp(), "1h"))

  notification_settings {
    enabled = false
  }

  # An hour after it was made, not after each apply.
  lifecycle {
    ignore_changes = [daily_recurrence_time]
  }
}

output "platform" {
  value = var.tee == "TDX" ? "azure-tdx" : "azure-sev-snp"
}

output "host" {
  value = "${var.ssh_user}@${azurerm_public_ip.tee.ip_address}"
}
