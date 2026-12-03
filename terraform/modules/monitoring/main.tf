# Alerting on built-in WAF metrics: an ONS topic with an email subscription
# and an alarm that fires when blocked-request volume spikes (possible attack
# or a policy mistake blocking real users).

resource "oci_ons_notification_topic" "alerts" {
  compartment_id = var.compartment_ocid
  name           = "${var.name_prefix}-waf-alerts"
  description    = "WAF blocked-request alerts"
  freeform_tags  = var.freeform_tags
}

resource "oci_ons_subscription" "email" {
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.alerts.id
  protocol       = "EMAIL"
  endpoint       = var.alarm_email
}

resource "oci_monitoring_alarm" "blocked" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.name_prefix}-waf-blocked-spike"
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_waf"
  severity              = "WARNING"
  is_enabled            = true

  query            = "HTTPRequests[1m]{action = \"RETURN_HTTP_RESPONSE\"}.sum() > ${tonumber(var.blocked_threshold_per_minute)}"
  pending_duration = "PT5M"
  message_format   = "ONS_OPTIMIZED"
  destinations     = [oci_ons_notification_topic.alerts.id]
  body             = "WAF blocked-request volume spiked; investigate attack or policy mistake."
  freeform_tags    = var.freeform_tags
}

output "test_surface" {
  value = {
    namespace    = "oci_waf"
    severity     = "WARNING"
    enabled      = true
    threshold    = var.blocked_threshold_per_minute
    topic_id     = oci_ons_notification_topic.alerts.id
    destinations = oci_monitoring_alarm.blocked.destinations
  }
}
