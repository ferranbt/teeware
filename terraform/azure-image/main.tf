# A confidential VM on Azure, SEV-SNP or with -var tee=TDX, that boots the disk mkosi built
# from the folder `images/mkosi` with its profile `azure`, reachable by SSH from one address:
#
#   terraform/azure-image/vhd.py disk.raw disk.vhd
#   terraform/record.sh mkosi-no-secure-boot azure-sev-snp terraform/azure-image \
#     -var subscription=... -var vhd=disk.vhd -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
#
# Azure does not delete a VM after a time. This one is stopped an hour after it is made,
# which ends what it costs to run: the rest stays until the destroy.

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

variable "vhd" {
  type        = string
  description = "The disk, as vhd.py makes it of what mkosi built with the profile azure"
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
  # The shutdown schedule's, and the uploaded disk's.
  resource_providers_to_register = ["Microsoft.DevTestLab", "Microsoft.Storage"]
  features {
    # The VM is not one of Terraform's resources: what it leaves goes with the group.
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}

resource "azurerm_resource_group" "tee" {
  name     = "teeware-image"
  location = local.location
}

resource "azurerm_virtual_network" "tee" {
  name                = "teeware-image"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  address_space       = ["10.0.0.0/24"]
}

resource "azurerm_subnet" "tee" {
  name                 = "teeware-image"
  resource_group_name  = azurerm_resource_group.tee.name
  virtual_network_name = azurerm_virtual_network.tee.name
  address_prefixes     = ["10.0.0.0/24"]
}

resource "azurerm_public_ip" "tee" {
  name                = "teeware-image"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  allocation_method   = "Static"
}

resource "azurerm_network_security_group" "ssh" {
  name                = "teeware-image-ssh"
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
  name                = "teeware-image"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location

  ip_configuration {
    name                          = "teeware-image"
    subnet_id                     = azurerm_subnet.tee.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.tee.id
  }
}

resource "azurerm_network_interface_security_group_association" "ssh" {
  network_interface_id      = azurerm_network_interface.tee.id
  network_security_group_id = azurerm_network_security_group.ssh.id
}

# A name of its own each time: Azure does not take a storage account's name back at once.
resource "random_string" "disk" {
  length  = 12
  upper   = false
  special = false
}

# The disk, as Azure takes one, uploaded.
resource "azurerm_storage_account" "disk" {
  name                     = "teeware${random_string.disk.result}"
  resource_group_name      = azurerm_resource_group.tee.name
  location                 = azurerm_resource_group.tee.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_storage_container" "disk" {
  name               = "disk"
  storage_account_id = azurerm_storage_account.disk.id
}

resource "azurerm_storage_blob" "disk" {
  name                 = "disk-${filemd5(var.vhd)}.vhd"
  storage_container_id = azurerm_storage_container.disk.id
  type                 = "Page"
  source               = var.vhd
}

# Azure makes the disk of a confidential VM only of an image of a gallery.
resource "azurerm_shared_image_gallery" "tee" {
  name                = "teeware_image"
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
}

resource "azurerm_shared_image" "tee" {
  name                = "teeware-image"
  gallery_name        = azurerm_shared_image_gallery.tee.name
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  os_type             = "Linux"
  hyper_v_generation  = "V2"
  # The disk is the machine as it is: who logs in is in it.
  specialized                       = true
  confidential_vm_supported         = true
  disk_controller_type_nvme_enabled = true

  identifier {
    publisher = "teeware"
    offer     = "image"
    sku       = "mkosi"
  }
}

resource "azurerm_shared_image_version" "tee" {
  name                = "1.0.0"
  gallery_name        = azurerm_shared_image_gallery.tee.name
  image_name          = azurerm_shared_image.tee.name
  resource_group_name = azurerm_resource_group.tee.name
  location            = azurerm_resource_group.tee.location
  blob_uri            = azurerm_storage_blob.disk.url
  storage_account_id  = azurerm_storage_account.disk.id

  target_region {
    name                   = azurerm_resource_group.tee.location
    regional_replica_count = 1
  }
}

resource "azurerm_managed_disk" "tee" {
  name                       = "teeware-image"
  resource_group_name        = azurerm_resource_group.tee.name
  location                   = azurerm_resource_group.tee.location
  storage_account_type       = "StandardSSD_LRS"
  create_option              = "FromImage"
  gallery_image_reference_id = azurerm_shared_image_version.tee.id
  os_type                    = "Linux"
  hyper_v_generation         = "V2"
  security_type              = "ConfidentialVM_VMGuestStateOnlyEncryptedWithPlatformKey"
}

# The VM is made by `az`: the provider makes no confidential VM of a disk that exists.
resource "terraform_data" "tee" {
  input = {
    group = azurerm_resource_group.tee.name
    disk  = azurerm_managed_disk.tee.id
    nic   = azurerm_network_interface.tee.id
    size  = local.size
  }
  depends_on = [azurerm_network_interface_security_group_association.ssh]

  # Secure Boot is off, for Azure's keys did not sign what it boots.
  provisioner "local-exec" {
    command = <<-EOT
      az vm create --resource-group ${self.input.group} --name teeware-image \
        --attach-os-disk ${self.input.disk} --os-type Linux --nics ${self.input.nic} \
        --size ${self.input.size} --security-type ConfidentialVM \
        --os-disk-security-encryption-type VMGuestStateOnly \
        --enable-vtpm true --enable-secure-boot false --output none
    EOT
  }
  provisioner "local-exec" {
    when    = destroy
    command = "az vm delete --yes --resource-group ${self.input.group} --name teeware-image"
  }
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "tee" {
  virtual_machine_id    = "${azurerm_resource_group.tee.id}/providers/Microsoft.Compute/virtualMachines/teeware-image"
  depends_on            = [terraform_data.tee]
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
  value = "root@${azurerm_public_ip.tee.ip_address}"
}
