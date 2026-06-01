variable "resource_group_name" {
  default = "rg-aipot-project"
}

variable "location" {
  default = "canadacentral"
}

variable "vm_size" {
  default = "Standard_B2s"
}

variable "admin_username" {
  default = "azureuser"
}

variable "admin_password" {
  description = "Admin password for the VM"
  sensitive   = true
}

variable "honeypot_password" {
  description = "Weak password for the honeypot SSH user (intentionally vulnerable)"
  default     = "password123"
}

variable "subscription_id" {
  description = "Azure subscription ID"
  sensitive   = true
}
