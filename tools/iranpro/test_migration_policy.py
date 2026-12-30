import json
import unittest
from migration_policy import prepare, validate
from test_hiddify_stage import backup

class MigrationPolicyTests(unittest.TestCase):
    def setUp(self):
        d = backup()
        d["hconfigs"] = [{"key": "mieru_enable", "value": True},
                         {"key": "proxy_path_client", "value": "synthetic-client-path"}]
        d["proxies"].append({"proto": "mieru", "enable": True})
        d["outbounds"] = [{"mode": "psiphon", "enabled": True},
                          {"mode": "socks", "enabled": True}]
        self.raw = json.dumps(d).encode()

    def test_only_mieru_disabled(self):
        c = prepare(self.raw)
        report = validate(self.raw, c)
        self.assertTrue(report["ok"])
        self.assertFalse(report["safe_to_cutover"])
        self.assertFalse(c["proxies"][-1]["enable"])
        self.assertFalse(c["hconfigs"][0]["value"])

    def test_subscription_path_change_refused(self):
        c = prepare(self.raw)
        c["hconfigs"][1]["value"] = "new-path"
        with self.assertRaises(ValueError):
            validate(self.raw, c)

    def test_user_change_refused(self):
        c = prepare(self.raw)
        c["users"][0]["usage_limit_GB"] = 0
        with self.assertRaises(ValueError):
            validate(self.raw, c)

    def test_psiphon_change_refused(self):
        c = prepare(self.raw)
        c["outbounds"][0]["enabled"] = False
        with self.assertRaises(ValueError):
            validate(self.raw, c)

    def test_domain_change_refused(self):
        c = prepare(self.raw)
        c["domains"][0]["domain"] = "new.invalid"
        with self.assertRaises(ValueError):
            validate(self.raw, c)

    def test_ownership_change_refused(self):
        c = prepare(self.raw)
        c["users"][0]["added_by_uuid"] = c["admin_users"][2]["uuid"]
        with self.assertRaises(ValueError):
            validate(self.raw, c)
