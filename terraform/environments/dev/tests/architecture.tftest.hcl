# Offline architecture tests. The OCI provider is mocked: no credentials, no
# network, no cloud resources. Plan-phase runs assert literal module settings;
# the apply-phase run asserts cross-resource wiring.

mock_provider "oci" {}

variables {
  region            = "ap-mumbai-1"
  compartment_ocid  = "ocid1.compartment.oc1..tftest"
  alarm_email       = "alerts@example.com"
  load_balancer_id  = "ocid1.loadbalancer.oc1..tftest"
  trusted_addresses = ["203.0.113.0/24", "198.51.100.0/24"]
  blocked_countries = []
}

run "policy_allows_trusted_addresses" {
  command = plan

  assert {
    condition     = module.waf.test_surface.trusted_count == 2
    error_message = "address list must contain every trusted CIDR"
  }

  assert {
    condition     = module.waf.test_surface.default_action == "allow"
    error_message = "default action must allow (rules do the blocking)"
  }
}

run "policy_has_named_block_action" {
  command = plan

  assert {
    condition     = module.waf.test_surface.has_block_403 == true
    error_message = "policy must define the 403 block action"
  }
}

run "rate_limiting_is_configured" {
  command = plan

  assert {
    condition     = module.waf.test_surface.rate_limit == 600
    error_message = "rate limit defaults to 600 requests per minute"
  }

  assert {
    condition     = module.waf.test_surface.rate_limit > 0 && module.waf.test_surface.rate_limit <= 100000
    error_message = "rate limit must be a sane per-minute budget"
  }
}

run "firewall_attaches_to_load_balancer" {
  command = plan

  assert {
    condition     = module.waf.test_surface.backend_type == "LOAD_BALANCER"
    error_message = "firewall must attach to a load balancer"
  }
}

run "alarm_reads_waf_namespace" {
  command = plan

  assert {
    condition     = module.monitoring.test_surface.namespace == "oci_waf"
    error_message = "alarm must read the built-in oci_waf metric namespace"
  }

  assert {
    condition     = module.monitoring.test_surface.enabled == true
    error_message = "alarm must be enabled"
  }
}

run "alarm_severity_is_warning" {
  command = plan

  assert {
    condition     = module.monitoring.test_surface.severity == "WARNING"
    error_message = "blocked-request spike alarm is WARNING, not page-worthy"
  }

  assert {
    condition     = module.monitoring.test_surface.threshold == 500
    error_message = "alarm fires above 500 blocked requests per minute by default"
  }
}

run "wiring_apply" {
  command = apply

  assert {
    condition     = module.waf.test_surface.firewall_policy == module.waf.test_surface.policy_id
    error_message = "firewall must reference the module's own policy"
  }

  assert {
    condition     = module.waf.test_surface.firewall_lb == module.waf.test_surface.lb_id
    error_message = "firewall must attach to the supplied load balancer"
  }

  assert {
    condition     = contains(module.monitoring.test_surface.destinations, module.monitoring.test_surface.topic_id)
    error_message = "alarm must deliver to the module's own topic"
  }
}
