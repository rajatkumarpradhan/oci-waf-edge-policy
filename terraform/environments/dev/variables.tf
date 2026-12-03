variable "region" {
  type        = string
  description = "Home or working OCI region, e.g. ap-mumbai-1."
}

variable "compartment_ocid" {
  type        = string
  description = "Compartment that owns all resources."
}

variable "alarm_email" {
  type        = string
  description = "Email address that receives WAF alerts."
}

variable "load_balancer_id" {
  type        = string
  description = "OCID of the load balancer the WAF protects."
}

variable "trusted_addresses" {
  type        = list(string)
  description = "CIDR ranges allowed through the admin path rule."
}

variable "blocked_countries" {
  type        = list(string)
  default     = []
  description = "ISO country codes blocked by the geo rule."
}

variable "name_prefix" {
  type        = string
  default     = "wafedge"
  description = "Prefix for display names."
}

variable "freeform_tags" {
  type = map(string)
  default = {
    project     = "oci-waf-edge-policy"
    environment = "dev"
  }
  description = "Freeform tags applied to created resources."
}
