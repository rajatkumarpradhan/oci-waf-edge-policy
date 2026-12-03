variable "compartment_ocid" {
  type        = string
  description = "Compartment that owns the topic and alarm."
}

variable "name_prefix" {
  type        = string
  description = "Prefix for display names."
}

variable "alarm_email" {
  type        = string
  description = "Email address subscribed to the alarm topic."

  validation {
    condition     = can(regex("^[^@]+@[^@]+\\.[^@]+$", var.alarm_email))
    error_message = "alarm_email must be a valid email address."
  }
}

variable "blocked_threshold_per_minute" {
  type        = number
  default     = 500
  description = "Alarm fires when WAF-blocked requests per minute exceed this."
}

variable "freeform_tags" {
  type        = map(string)
  default     = {}
  description = "Freeform tags applied to created resources."
}
