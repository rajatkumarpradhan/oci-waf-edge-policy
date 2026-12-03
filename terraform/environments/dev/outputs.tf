output "policy_id" {
  value       = module.waf.policy_id
  description = "OCID of the WAF policy."
}

output "firewall_id" {
  value       = module.waf.firewall_id
  description = "OCID of the web app firewall attachment."
}
