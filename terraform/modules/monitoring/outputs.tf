output "topic_id" {
  value       = oci_ons_notification_topic.alerts.id
  description = "OCID of the alert notification topic."
}

output "alarm_id" {
  value       = oci_monitoring_alarm.blocked.id
  description = "OCID of the blocked-requests alarm."
}
