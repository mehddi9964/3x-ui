"""Synthetic disabled-candidate tests, no production secrets."""
import json
import copy
import unittest

from test_hiddify_stage import backup
from prepare_xray_candidate import plan

class CandidateTests(unittest.TestCase):
    def setUp(self):
        d = backup()
        self.raw = json.dumps(d).encode()
        clients = [{"id": u["uuid"], "email": u["uuid"], "flow": ""} for u in d["users"] if u["is_active"]]
        self.cfg = {"inbounds": [{"tag": "fixture", "listen": "127.0.0.1",
                    "port": 12345, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": clients},
                    "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/test"}},
                    "sniffing": {"enabled": False}}]}
    def test_candidate(self):
        original = copy.deepcopy(self.cfg)
        dto, r = plan(self.raw, self.cfg)
        self.assertEqual(self.cfg, original)
        self.assertEqual(r["matched_active_xray_clients"], 2)
        self.assertFalse(dto["enable"])
        self.assertTrue(dto["excludeFromSub"])
        self.assertFalse(r["safe_to_cutover"])
        self.assertEqual(dto["streamSettings"], original["inbounds"][0]["streamSettings"])
        self.assertEqual([x["id"] for x in dto["settings"]["clients"]],
                         [x["id"] for x in original["inbounds"][0]["settings"]["clients"]])
        self.assertTrue(all(not x["enable"] for x in dto["settings"]["clients"]))
    def test_missing(self):
        self.cfg["inbounds"][0]["settings"]["clients"].pop()
        with self.assertRaises(ValueError):
            plan(self.raw, self.cfg)
    def test_duplicate(self):
        c = self.cfg["inbounds"][0]["settings"]["clients"]
        c.append(copy.deepcopy(c[0]))
        with self.assertRaises(ValueError):
            plan(self.raw, self.cfg)
    def test_transport(self):
        self.cfg["inbounds"][0]["streamSettings"]["network"] = "tcp"
        with self.assertRaises(ValueError):
            plan(self.raw, self.cfg)

if __name__ == "__main__":
    unittest.main()
