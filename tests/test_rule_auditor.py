import json
import unittest

from fn.rules.rule_auditor import (
    audit,
    handle,
    normalize_action,
    normalize_rule,
)

ALLOW = {"name": "allow", "type": "ALLOW"}
BLOCK = {"name": "block-403", "type": "RETURN_HTTP_RESPONSE", "code": 403}
DENY_GEO = {"name": "block-geo", "type": "ACCESS_CONTROL", "action": "block-403", "condition": "source.geo.country_code == 'KP'"}
RATE = {"name": "limit", "type": "REQUEST_RATE_LIMITING", "action": "block-403", "requests_limit": 600}
ALLOW_TRUSTED = {"name": "allow-trusted", "type": "ACCESS_CONTROL", "action": "allow", "condition": "source.address == '203.0.113.10'"}

ACTIONS = [ALLOW, BLOCK]


class TestNormalizeAction(unittest.TestCase):
    def test_good_action(self):
        a = normalize_action(dict(BLOCK))
        self.assertEqual(a["code"], 403)

    def test_unknown_type_rejected(self):
        with self.assertRaises(ValueError):
            normalize_action({"name": "x", "type": "DENY"})

    def test_response_needs_valid_code(self):
        with self.assertRaises(ValueError):
            normalize_action({"name": "x", "type": "RETURN_HTTP_RESPONSE", "code": 200})
        with self.assertRaises(ValueError):
            normalize_action({"name": "x", "type": "RETURN_HTTP_RESPONSE", "code": True})

    def test_bad_name_rejected(self):
        with self.assertRaises(ValueError):
            normalize_action({"name": "bad name!", "type": "ALLOW"})

    def test_non_dict_rejected(self):
        with self.assertRaises(ValueError):
            normalize_action(["x"])


class TestNormalizeRule(unittest.TestCase):
    def test_good_rule(self):
        r = normalize_rule(dict(RATE))
        self.assertEqual(r["type"], "REQUEST_RATE_LIMITING")

    def test_unknown_type_rejected(self):
        with self.assertRaises(ValueError):
            normalize_rule({"name": "x", "type": "MAGIC", "action": "allow"})

    def test_missing_action_rejected(self):
        with self.assertRaises(ValueError):
            normalize_rule({"name": "x", "type": "ACCESS_CONTROL"})

    def test_rate_limit_needs_limit(self):
        with self.assertRaises(ValueError):
            normalize_rule({"name": "x", "type": "REQUEST_RATE_LIMITING", "action": "block-403"})
        with self.assertRaises(ValueError):
            normalize_rule({"name": "x", "type": "REQUEST_RATE_LIMITING", "action": "block-403", "requests_limit": 0})


class TestAudit(unittest.TestCase):
    def test_clean_set_passes(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(r)) for r in (ALLOW_TRUSTED, DENY_GEO, RATE)]
        self.assertEqual(audit(actions, rules, "allow"), [])

    def test_missing_default_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(r)) for r in (DENY_GEO, RATE)]
        self.assertTrue(any("default_action" in f for f in audit(actions, rules, None)))

    def test_undeclared_default_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(r)) for r in (DENY_GEO, RATE)]
        self.assertTrue(any("not a declared action" in f for f in audit(actions, rules, "ghost")))

    def test_empty_rules_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        self.assertTrue(any("empty" in f for f in audit(actions, [], "allow")))

    def test_duplicate_names_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(DENY_GEO)), normalize_rule(dict(DENY_GEO)), normalize_rule(dict(RATE))]
        self.assertTrue(any("duplicate" in f for f in audit(actions, rules, "allow")))

    def test_undeclared_action_ref_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        bad = {"name": "x", "type": "ACCESS_CONTROL", "action": "ghost"}
        rules = [normalize_rule(bad), normalize_rule(dict(RATE))]
        self.assertTrue(any("undeclared action" in f for f in audit(actions, rules, "allow")))

    def test_allow_before_deny_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        broad_allow = normalize_rule({"name": "allow-all", "type": "ACCESS_CONTROL", "action": "allow"})
        rules = [broad_allow, normalize_rule(dict(DENY_GEO)), normalize_rule(dict(RATE))]
        self.assertTrue(any("never run" in f for f in audit(actions, rules, "allow")))

    def test_deny_before_allow_ok(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(DENY_GEO)), normalize_rule(dict(ALLOW_TRUSTED)), normalize_rule(dict(RATE))]
        findings = audit(actions, rules, "allow")
        self.assertFalse(any("never run" in f for f in findings))

    def test_missing_rate_limit_flagged(self):
        actions = [normalize_action(dict(a)) for a in ACTIONS]
        rules = [normalize_rule(dict(DENY_GEO))]
        self.assertTrue(any("rate-limiting" in f for f in audit(actions, rules, "allow")))


class TestHandle(unittest.TestCase):
    def test_handle_good(self):
        payload = {"default_action": "allow", "actions": ACTIONS, "rules": [ALLOW_TRUSTED, DENY_GEO, RATE]}
        out = handle(json.dumps(payload))
        self.assertTrue(out["ok"])
        self.assertEqual(out["verdict"], "pass")
        self.assertEqual(out["rule_count"], 3)

    def test_handle_bad(self):
        payload = {"actions": ACTIONS, "rules": [DENY_GEO]}
        out = handle(json.dumps(payload))
        self.assertTrue(out["ok"])
        self.assertEqual(out["verdict"], "fail")

    def test_handle_invalid_json(self):
        self.assertFalse(handle("{oops")["ok"])

    def test_handle_non_object(self):
        self.assertFalse(handle(json.dumps([1]))["ok"])

    def test_handle_bad_rule(self):
        payload = {"actions": ACTIONS, "rules": [{"name": "x", "type": "MAGIC", "action": "allow"}]}
        out = handle(json.dumps(payload))
        self.assertFalse(out["ok"])
        self.assertIn("unknown rule type", out["error"])


if __name__ == "__main__":
    unittest.main()
