module "waf" {
  source = "../../modules/waf"

  compartment_ocid  = var.compartment_ocid
  name_prefix       = var.name_prefix
  load_balancer_id  = var.load_balancer_id
  trusted_addresses = var.trusted_addresses
  blocked_countries = var.blocked_countries
  freeform_tags     = var.freeform_tags
}

module "monitoring" {
  source = "../../modules/monitoring"

  compartment_ocid = var.compartment_ocid
  name_prefix      = var.name_prefix
  alarm_email      = var.alarm_email
  freeform_tags    = var.freeform_tags
}
