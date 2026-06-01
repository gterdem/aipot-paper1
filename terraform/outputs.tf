output "public_ip" {
  description = "Public IP address of the honeypot VM"
  value       = azurerm_public_ip.honeypot.ip_address
}

output "resource_group" {
  description = "Resource group name"
  value       = azurerm_resource_group.main.name
}

output "vm_name" {
  description = "Virtual machine name"
  value       = azurerm_linux_virtual_machine.honeypot.name
}
