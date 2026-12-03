# oci-waf-edge-policy

Edge protection for a web workload using only **built-in OCI services**: a WAF (Web Application Firewall) policy with access-control rules (blocklist, geo-filtering, rate limiting) attached to a load balancer, plus Monitoring/ONS alerting on blocked-request metrics. Includes a dependency-free Python auditor that checks a WAF access-control rule set for ordering and safety mistakes before it ships.

## Deployment status (read this first)

Nothing in this repo has been applied to a live OCI tenancy. What has actually run, in CI and locally:

- `terraform fmt`, `init -backend=false`, `validate` and `terraform test` (7 offline architecture tests against the OCI provider's mock mode, Terraform 1.17.2, no cloud credentials)
- Python unit tests (matrix 3.10-3.12) plus a demo run of the rule auditor against a bundled simulated rule set, clearly labeled as simulated

What has NOT run: no `terraform apply`, no real WAF deployed, no real traffic blocked. The sample rule set under `fn/` is **simulated**, hand-written to exercise the auditor; it is not an exported OCI object. The load balancer OCID is a variable you must supply for a real apply.

## What it does

- **waf**: a network address list (office/VPN egress IPs allowed) and a WAF policy with named actions, an allow rule for trusted addresses, a geo blocklist, rate limiting per client IP, and a default action; plus the Web App Firewall attachment to a load balancer
- **monitoring**: ONS topic + email subscription and an alarm on WAF blocked-request metrics
- **auditor** (`fn/rules/rule_auditor.py`): validates a rule set JSON (deny-before-allow ordering, default action present, valid action names, rate-limit sanity, no duplicate rule names) offline

## Layout

    terraform/
      modules/{waf,monitoring}
      environments/dev/  composition root + architecture.tftest.hcl (7 offline tests)
    fn/rules/            rule auditor (Python, dependency-free)
    tests/               Python unit tests (auditor logic + Terraform hygiene)
    .github/workflows/   CI: Python matrix + terraform fmt/init/validate/test

## Local usage (no cloud needed)

    python -m unittest discover -s tests -v
    python fn/rules/rule_auditor.py < fn/sample_rule_set.json

Terraform (requires OCI credentials only for a real apply):

    cd terraform/environments/dev
    cp terraform.tfvars.example terraform.tfvars   # fill in your values
    terraform init && terraform plan
