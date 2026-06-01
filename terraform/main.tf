terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
  subscription_id                 = var.subscription_id
}

# ============================================================
# Resource Group
# ============================================================
resource "azurerm_resource_group" "main" {
  name     = var.resource_group_name
  location = var.location
}

# ============================================================
# Virtual Network + Subnet
# ============================================================
resource "azurerm_virtual_network" "main" {
  name                = "vnet-aipot"
  address_space       = ["10.0.0.0/16"]
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
}

resource "azurerm_subnet" "target" {
  name                 = "snet-target"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.0.1.0/24"]
}

# ============================================================
# Network Security Group — Open for attack (Phase 1)
# ============================================================
resource "azurerm_network_security_group" "honeypot" {
  name                = "nsg-honeypot"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name

  # SSH — intentionally open for brute-force target
  security_rule {
    name                       = "Allow-SSH"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  # FTP — intentionally open for anonymous access
  security_rule {
    name                       = "Allow-FTP"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "21"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  # FTP passive data ports
  security_rule {
    name                       = "Allow-FTP-Passive"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "40000-40100"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  # Juice Shop web app
  security_rule {
    name                       = "Allow-JuiceShop"
    priority                   = 130
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3000"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# ============================================================
# Public IP
# ============================================================
resource "azurerm_public_ip" "honeypot" {
  name                = "pip-honeypot"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

# ============================================================
# Network Interface
# ============================================================
resource "azurerm_network_interface" "honeypot" {
  name                = "nic-honeypot"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.target.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.honeypot.id
  }
}

# Associate NSG with NIC
resource "azurerm_network_interface_security_group_association" "honeypot" {
  network_interface_id      = azurerm_network_interface.honeypot.id
  network_security_group_id = azurerm_network_security_group.honeypot.id
}

# ============================================================
# Virtual Machine
# ============================================================
resource "azurerm_linux_virtual_machine" "honeypot" {
  name                            = "vm-honeypot"
  location                        = azurerm_resource_group.main.location
  resource_group_name             = azurerm_resource_group.main.name
  size                            = var.vm_size
  admin_username                  = var.admin_username
  admin_password                  = var.admin_password
  disable_password_authentication = false
  network_interface_ids           = [azurerm_network_interface.honeypot.id]

  custom_data = base64encode(templatefile("cloud-init.yaml", {
    public_ip         = azurerm_public_ip.honeypot.ip_address
    honeypot_password = var.honeypot_password
  }))

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts"
    version   = "latest"
  }

  lifecycle {
    ignore_changes = [custom_data]
  }
}
