output "policy_id" {
  value       = oci_waf_web_app_firewall_policy.this.id
  description = "OCID of the WAF policy."
}

output "firewall_id" {
  value       = oci_waf_web_app_firewall.this.id
  description = "OCID of the web app firewall attachment."
}
