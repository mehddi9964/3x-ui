"""Synthetic tests. This repository deliberately contains no customer backup."""
import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from hiddify_stage import ALL_SECTIONS, stage, visible_user_ids

def backup():
    d = {k: [] for k in ALL_SECTIONS}
    owner, a, b = [str(uuid.uuid4()) for _ in range(3)]
    def admin(i, p, role):
        return {"uuid": i, "parent_admin_uuid": p, "mode": role, "capabilities": {}}
    d["admin_users"] = [admin(owner, owner, "super_admin"), admin(a, owner, "agent"),
                        admin(b, owner, "agent")]
    def user(p, deleted=False):
        return {"uuid": str(uuid.uuid4()), "added_by_uuid": p,
                "enable": not deleted, "deleted": deleted, "is_active": not deleted,
                "usage_limit_GB": 20.25, "current_usage_GB": 1.5, "package_days": 90,
                "start_date": None, "mode": "no_reset"}
    d["users"] = [user(a), user(b), user(a, True)]
    d["domains"] = [{"domain": "example.invalid", "mode": "direct"}]
    d["proxies"] = [{"name": "same", "proto": "vless", "enable": True},
                    {"name": "same", "proto": "vmess", "enable": True}]
    return d

class StageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src, self.dest = self.root/"input.json", self.root/"candidate"
        self.data = backup()

    def write(self):
        self.src.write_text(json.dumps(self.data, indent=2))

    def test_roundtrip_and_scope(self):
        self.write()
        result = stage(self.src, self.dest)
        self.assertTrue(result["ok"])
        self.assertFalse(result["safe_to_cutover"])
        with sqlite3.connect(self.dest/"shadow.sqlite3") as c:
            self.assertEqual(c.execute("SELECT raw FROM snapshot").fetchone()[0], self.src.read_bytes())
            owner, a, b = [x["uuid"] for x in self.data["admin_users"]]
            u, v, deleted = [x["uuid"] for x in self.data["users"]]
            self.assertEqual(visible_user_ids(c, owner), {u,v})
            self.assertEqual(visible_user_ids(c, a), {u})
            self.assertEqual(visible_user_ids(c, b), {v})
            self.assertEqual(visible_user_ids(c, "unknown"), set())
            self.assertEqual(c.execute("SELECT count(*) FROM users").fetchone()[0], 3)
            self.assertEqual(c.execute("SELECT count(*) FROM records WHERE section='proxies'").fetchone()[0], 2)
        with self.assertRaises(FileExistsError):
            stage(self.src, self.dest)

    def test_orphan(self):
        self.data["users"][0]["added_by_uuid"] = str(uuid.uuid4())
        self.write()
        with self.assertRaises(ValueError):
            stage(self.src, self.dest)
        self.assertFalse(self.dest.exists())

    def test_cycle(self):
        a,b = self.data["admin_users"][1:]
        a["parent_admin_uuid"], b["parent_admin_uuid"] = b["uuid"], a["uuid"]
        self.write()
        with self.assertRaises(ValueError):
            stage(self.src, self.dest)
        self.assertFalse(self.dest.exists())

    def test_deleted_enabled(self):
        self.data["users"][2]["enable"] = True
        self.write()
        with self.assertRaises(ValueError):
            stage(self.src, self.dest)
        self.assertFalse(self.dest.exists())

    def test_duplicate_uuid(self):
        self.data["users"][0]["uuid"] = self.data["users"][1]["uuid"]
        self.write()
        with self.assertRaises(ValueError):
            stage(self.src, self.dest)
        self.assertFalse(self.dest.exists())

if __name__ == "__main__":
    unittest.main()
