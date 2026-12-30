#!/usr/bin/env python3
"""Read-only, per-admin Hiddify compatibility adapter for the migration.
No owner token is shared with agents. Existing Hiddify enforces real quotas and
authorizes every request. No data-plane or service changes.
"""
import http.client
import json
import re
import uuid

MAX_RESPONSE = 16 * 1024 * 1024
PATH_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
ROUTES = {
    "me": "admins/me/",
    "users": "users/",
    "admins": "admins/",
    "domains": "domains-page/",
    "outbounds": "outbounds/",
}

class UpstreamError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(f"legacy API status {status}")

def canonical_uuid(value):
    if not isinstance(value, str):
        raise ValueError("invalid UUID")
    canonical = str(uuid.UUID(value))
    if value.lower() != canonical:
        raise ValueError("invalid UUID")
    return canonical

class LegacyAdminClient:
    def __init__(self, admin_path, admin_key, *, port=9000):
        if not isinstance(admin_path, str) or not PATH_RE.fullmatch(admin_path):
            raise ValueError("invalid legacy admin path")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid port")
        self.base = "/" + admin_path + "/api/v2/admin/"
        self._key = canonical_uuid(admin_key)
        self.port = port

    def _get(self, suffix):
        # No proxy environment, redirect following, arbitrary remote host,
        # persistent cookies, mutation methods or URL supplied by callers.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=12)
        try:
            conn.request("GET", self.base + suffix, headers={
                "Hiddify-API-Key": self._key, "Accept": "application/json",
                "Connection": "close"
            })
            resp = conn.getresponse()
            if resp.status != 200:
                raise UpstreamError(resp.status)
            if "json" not in resp.getheader("Content-Type", "").lower():
                raise UpstreamError(502)
            raw = resp.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise UpstreamError(502)
            return json.loads(raw)
        finally:
            conn.close()

    def get(self, resource):
        if resource not in ROUTES:
            raise ValueError("unsupported route")
        return self._get(ROUTES[resource])

    def user(self, user_id):
        return self._get("users/" + canonical_uuid(user_id) + "/")

    def verify_identity(self):
        row = self.get("me")
        if canonical_uuid(row.get("uuid")) != self._key:
            raise UpstreamError(502)
        if row.get("mode") not in ("super_admin", "admin", "agent"):
            raise UpstreamError(403)
        return row

    def list_users(self):
        rows = self.get("users")
        if canonical_uuid(rows.get("me_uuid")) != self._key:
            raise UpstreamError(502)
        if not isinstance(rows.get("users"), list):
            raise UpstreamError(502)
        return rows
