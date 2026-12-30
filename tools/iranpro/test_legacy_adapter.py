"""Tests for loopback legacy API adapter; no real user data."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
import uuid

from legacy_adapter import LegacyAdminClient, UpstreamError
from verify_live_scopes import verify, descend
from test_hiddify_stage import backup

class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.data = backup()
        self.a, self.b = [x["uuid"] for x in self.data["admin_users"][1:]]
        self.ua, self.ub = [x["uuid"] for x in self.data["users"][:2]]
        self.hits = []
        test = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                actor = self.headers.get("Hiddify-API-Key")
                test.hits.append((self.command, actor, self.path))
                admins = {x["uuid"]:x for x in test.data["admin_users"]}
                scope = descend(test.data["admin_users"], actor)
                rows = [{"uuid":u["uuid"], "owner_uuid":u["added_by_uuid"]}
                        for u in test.data["users"] if not u["deleted"] and u["added_by_uuid"] in scope]
                if actor not in admins:
                    self.send_error(403)
                    return
                suffix = self.path.removeprefix("/private/api/v2/admin/")
                if suffix == "admins/me/":
                    obj = admins[actor]
                elif suffix == "users/":
                    obj = {"me_uuid":actor,"users":rows,"link_domains":[{"domain":"example.invalid"}]}
                elif suffix.startswith("users/"):
                    match = [r for r in rows if r["uuid"]==suffix.split("/")[1]]
                    if not match:
                        self.send_error(404)
                        return
                    obj = {"user":match[0]}
                elif suffix == "domains-page/":
                    self.send_response(302)
                    self.send_header("Location","http://127.0.0.1:1/")
                    self.end_headers()
                    return
                else:
                    self.send_error(404)
                    return
                body=json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(("127.0.0.1",0),H)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def client(self,a):
        return LegacyAdminClient("private",a,port=self.server.server_port)

    def test_isolation(self):
        a,b = self.client(self.a),self.client(self.b)
        self.assertEqual(a.verify_identity()["uuid"],self.a)
        self.assertEqual([u["uuid"] for u in a.list_users()["users"]],[self.ua])
        self.assertEqual([u["uuid"] for u in b.list_users()["users"]],[self.ub])
        with self.assertRaises(UpstreamError) as err:
            a.user(self.ub)
        self.assertEqual(err.exception.status,404)
        self.assertTrue(all(x[0]=="GET" for x in self.hits))

    def test_route_and_redirect_rejected(self):
        c = self.client(self.a)
        with self.assertRaises(ValueError):c.get("../backup/download/")
        with self.assertRaises(ValueError):c.user("../users/")
        with self.assertRaises(UpstreamError) as err:c.get("domains")
        self.assertEqual(err.exception.status,302)

    def test_verify_full(self):
        r = verify(json.dumps(self.data).encode(), self.client)
        self.assertTrue(r["legacy_api_scope_verified"])
        self.assertFalse(r["native_ui_scope_verified"])
        self.assertFalse(r["safe_to_cutover"])
        self.assertEqual([a["visible_users"] for a in r["accounts"]],[2,1,1])

if __name__ == "__main__":
    unittest.main()
