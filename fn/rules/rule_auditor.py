"""WAF access-control rule auditor (dependency-free).

Validates a WAF access-control rule set (JSON) for ordering and safety:
deny/block rules evaluated before broad allow rules, a default action always
present, valid action names, rate-limit sanity, no duplicate rule names.
Runs offline; input shape:

  {"default_action": "allow",
   "actions": [{"name": "allow", "type": "ALLOW"}, ...],
   "rules": [{"name": "...", "action": "...", "type": "ACCESS_CONTROL"}, ...]}

NOTE: this tool does not call OCI. The bundled sample is simulated,
hand-written data, clearly labeled.
"""

import json
import re
import sys

VALID_ACTION_TYPES = ("ALLOW", "CHECK", "RETURN_HTTP_RESPONSE")
VALID_RULE_TYPES = ("ACCESS_CONTROL", "REQUEST_RATE_LIMITING", "PROTECTION")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_]{0,63}$")


def normalize_action(action):
    """Validate one named action and return a normalized dict."""
    if not isinstance(action, dict):
        raise ValueError("action must be a JSON object")
    name = action.get("name")
    atype = action.get("type")
    if not name or not isinstance(name, str):
        raise ValueError("action name missing")
    if not NAME_RE.match(name):
        raise ValueError("invalid action name: %r" % name)
    if atype not in VALID_ACTION_TYPES:
        raise ValueError("unknown action type: %r" % (atype,))
    code = action.get("code")
    if atype == "RETURN_HTTP_RESPONSE":
        if isinstance(code, bool) or not isinstance(code, int) or code < 400 or code > 599:
            raise ValueError("action %r needs an HTTP code 400-599" % name)
    return {"name": name, "type": atype, "code": code}


def normalize_rule(rule):
    """Validate one access-control rule and return a normalized dict."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be a JSON object")
    name = rule.get("name")
    rtype = rule.get("type")
    action = rule.get("action")
    if not name or not isinstance(name, str):
        raise ValueError("rule name missing")
    if not NAME_RE.match(name):
        raise ValueError("invalid rule name: %r" % name)
    if rtype not in VALID_RULE_TYPES:
        raise ValueError("unknown rule type: %r" % (rtype,))
    if not action or not isinstance(action, str):
        raise ValueError("rule %r has no action" % name)
    condition = rule.get("condition")
    if condition is not None and not isinstance(condition, str):
        raise ValueError("rule %r condition must be a string" % name)
    if rtype == "REQUEST_RATE_LIMITING":
        limit = rule.get("requests_limit")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("rule %r needs a positive requests_limit" % name)
    return {"name": name, "type": rtype, "action": action, "condition": condition}


def audit(actions, rules, default_action):
    """Audit normalized rules and return a list of findings (strings)."""
    findings = []
    action_types = {a["name"]: a["type"] for a in actions}
    if default_action is None:
        findings.append("no default_action set; unmatched traffic behavior is undefined")
    elif default_action not in action_types:
        findings.append("default_action %r is not a declared action" % default_action)
    if not rules:
        findings.append("rule set is empty; everything hits the default action")
    seen = set()
    for rule in rules:
        if rule["name"] in seen:
            findings.append("duplicate rule name %r" % rule["name"])
        seen.add(rule["name"])
        if rule["action"] not in action_types:
            findings.append("rule %r references undeclared action %r" % (rule["name"], rule["action"]))
    # Ordering: a broad allow (no condition, or an always-true one) matches
    # everything, so any deny listed after it can never run. A scoped allow
    # (with a real condition) is fine before denies.
    for i, rule in enumerate(rules):
        broad = rule["condition"] is None or rule["condition"].strip() in ("", "true")
        if broad and action_types.get(rule["action"]) == "ALLOW" and rule["type"] == "ACCESS_CONTROL":
            later_denies = [
                r for r in rules[i + 1:]
                if action_types.get(r["action"]) == "RETURN_HTTP_RESPONSE"
            ]
            if later_denies:
                findings.append(
                    "allow rule %r precedes deny rules (%s); denies may never run"
                    % (rule["name"], ", ".join(r["name"] for r in later_denies))
                )
            break
    rate_rules = [r for r in rules if r["type"] == "REQUEST_RATE_LIMITING"]
    if not rate_rules:
        findings.append("no rate-limiting rule; a single client can flood the origin")
    return findings


def handle(raw):
    """Entry point: raw JSON rule set -> result dict."""
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid JSON"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "payload must be a JSON object"}
    try:
        actions = [normalize_action(a) for a in payload.get("actions", [])]
        rules = [normalize_rule(r) for r in payload.get("rules", [])]
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    findings = audit(actions, rules, payload.get("default_action"))
    return {
        "ok": True,
        "rule_count": len(rules),
        "verdict": "pass" if not findings else "fail",
        "findings": findings,
    }


if __name__ == "__main__":
    data = sys.stdin.read()
    print(json.dumps(handle(data), indent=2, sort_keys=True))
