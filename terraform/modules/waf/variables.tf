variable "compartment_ocid" {
  type        = string
  description = "Compartment that owns the WAF resources."
}

variable "name_prefix" {
  type        = string
  description = "Prefix for display names."
}

variable "load_balancer_id" {
  type        = string
  description = "OCID of the load balancer the firewall protects."
}

variable "trusted_addresses" {
  type        = list(string)
  description = "CIDR ranges (office/VPN egress) allowed through the admin path rule."
}

variable "blocked_countries" {
  type        = list(string)
  default     = []
  description = "ISO 3166-1 alpha-2 country codes blocked by the geo rule."
}

variable "rate_limit_per_minute" {
  type        = number
  default     = 600
  description = "Per-client request budget enforced by the rate-limiting rule."

  validation {
    condition     = var.rate_limit_per_minute > 0 && var.rate_limit_per_minute <= 100000
    error_message = "rate limit must be between 1 and 100000 requests per minute."
  }
}

variable "freeform_tags" {
  type        = map(string)
  default     = {}
  description = "Freeform tags applied to created resources."
}
