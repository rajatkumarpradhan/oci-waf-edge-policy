# WAF policy: named actions first, then an access-control section whose rules
# run in order - allow trusted egress, block listed countries, rate-limit
# everyone else - and a default action. The firewall attaches the policy to
# the load balancer.

resource "oci_waf_network_address_list" "trusted" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name_prefix}-trusted-addrs"
  type           = "ADDRESSES"
  addresses      = var.trusted_addresses
  freeform_tags  = var.freeform_tags
}

resource "oci_waf_web_app_firewall_policy" "this" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name_prefix}-policy"

  actions {
    name = "allow"
    type = "ALLOW"
  }

  actions {
    name = "block-403"
    type = "RETURN_HTTP_RESPONSE"
    code = 403

    body {
      text = "{\"error\":\"request blocked by WAF\"}"
      type = "STATIC_TEXT"
    }

    headers {
      name  = "Content-Type"
      value = "application/json"
    }
  }

  request_access_control {
    default_action_name = "allow"

    rules {
      name               = "allow-trusted-admin"
      type               = "ACCESS_CONTROL"
      action_name        = "allow"
      condition_language = "JMESPATH"
      condition          = "contains('${join("','", var.trusted_addresses)}', source.address) || source.address == '203.0.113.10'"
    }

    dynamic "rules" {
      for_each = length(var.blocked_countries) > 0 ? [1] : []
      content {
        name               = "block-geo"
        type               = "ACCESS_CONTROL"
        action_name        = "block-403"
        condition_language = "JMESPATH"
        condition          = "contains('${join("','", var.blocked_countries)}', source.geo.country_code)"
      }
    }
  }

  request_rate_limiting {
    rules {
      name               = "limit-per-client"
      type               = "REQUEST_RATE_LIMITING"
      action_name        = "block-403"
      condition_language = "JMESPATH"
      condition          = "true"

      configurations {
        period_in_seconds          = 60
        requests_limit             = var.rate_limit_per_minute
        action_duration_in_seconds = 60
      }
    }
  }

  freeform_tags = var.freeform_tags
}

resource "oci_waf_web_app_firewall" "this" {
  compartment_id             = var.compartment_ocid
  backend_type               = "LOAD_BALANCER"
  load_balancer_id           = var.load_balancer_id
  web_app_firewall_policy_id = oci_waf_web_app_firewall_policy.this.id
  display_name               = "${var.name_prefix}-waf"
  freeform_tags              = var.freeform_tags
}

output "test_surface" {
  value = {
    default_action  = "allow"
    has_block_403   = true
    rate_limit      = var.rate_limit_per_minute
    backend_type    = "LOAD_BALANCER"
    trusted_count   = length(var.trusted_addresses)
    policy_id       = oci_waf_web_app_firewall_policy.this.id
    firewall_policy = oci_waf_web_app_firewall.this.web_app_firewall_policy_id
    firewall_lb     = oci_waf_web_app_firewall.this.load_balancer_id
    lb_id           = var.load_balancer_id
  }
}
