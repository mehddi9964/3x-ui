#!/usr/bin/env python3
"""Verify live Hiddify ownership and legacy subscription metadata without writes.

Input is a fresh server-local snapshot; output is aggregate counts only.
This tests the legacy authority, NOT authentication in the native 3x-ui UI.
"""
import argparse
import json
import sys

from hiddify_stage import checked_data, MAX_SOURCE
from legacy_adapter import LegacyAdminClient, UpstreamError, canonical_uuid

def descend(admins, actor):
    allowed = {actor}
    for _ in range(len(admins)):
        more = {a["uuid"] for a in admins if a.get("parent_admin_uuid") in allowed}
        if more <= allowed:
            break
        allowed |= more
    return allowed

def verify(raw, make_client):
    d, _ = checked_data(raw)
    users = {u["uuid"]:u for u in d["users"] if not u["deleted"]}
    admins = d["admin_users"]
    if not admins:
        raise ValueError("no admins")
    reports = []
    for i, a in enumerate(admins, 1):
        actor = a["uuid"]
        scope = descend(admins, actor)
        expected = {uid for uid,u in users.items() if u["added_by_uuid"] in scope}
        c = make_client(actor)
        me = c.verify_identity()
        if me.get("mode") != a["mode"]:
            raise ValueError("admin role mismatch")
        page = c.list_users()
        actual = {}
        for u in page["users"]:
            uid = canonical_uuid(u["uuid"])
            if uid in actual:
                raise ValueError("duplicate live row")
            actual[uid] = u
        if set(actual) != expected:
            raise ValueError("scope mismatch or snapshot changed")
        for uid,u in actual.items():
            if u.get("owner_uuid") != users[uid]["added_by_uuid"]:
                raise ValueError("owner mismatch")
        # These are the existing panel's advertised link metadata. Never
        # print or return the paths: they can contain sensitive identifiers.
        links = page.get("link_domains")
        if not isinstance(links, list) or not links:
            raise ValueError("subscription metadata missing")
        # Multiple admins may have distinct metadata; don't assume all
        # identical. Keep each account's original subscription authority.
        outside = sorted(set(users) - expected)
        denied = 0
        if outside:
            # One cross-owner object request per agent, GET only.
            try:
                c.user(outside[0])
            except UpstreamError as e:
                if e.status not in (403, 404):
                    raise
                denied = 1
            else:
                raise ValueError("cross-owner access allowed")
        reports.append({"index": i, "role": a["mode"], "visible_users": len(actual),
                        "cross_owner_denied": bool(denied),
                        "link_metadata_present": True})
    return {"ok": True, "legacy_api_scope_verified": True,
            "legacy_link_metadata_present": True, "live_users_verified": len(users),
            "accounts": reports, "native_ui_scope_verified": False, "safe_to_cutover": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot")
    args = parser.parse_args()
    try:
        with open(args.snapshot, "rb") as f:
            raw = f.read(MAX_SOURCE + 1)
        if len(raw) > MAX_SOURCE:
            raise ValueError("snapshot too large")
        d, _ = checked_data(raw)
        roots = {x["unique_id"] for x in d["childs"] if x.get("id") == 0}
        paths = {x["value"] for x in d["hconfigs"] if x.get("key") == "proxy_path_admin"
                 and x.get("child_unique_id") in roots}
        if len(paths) != 1:
            raise ValueError("ambiguous root admin path")
        admin_path = paths.pop()
        result = verify(raw, lambda actor: LegacyAdminClient(admin_path, actor))
    except (OSError, ValueError, UpstreamError, KeyError, TypeError, AttributeError):
        result = {"ok": False, "error": "scope verification refused (fresh snapshot or upstream access needed)",
                  "safe_to_cutover": False}
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
