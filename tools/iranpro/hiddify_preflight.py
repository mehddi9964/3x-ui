#!/usr/bin/env python3
"""Read-only preflight for a Hiddify JSON backup. Python 3.10+; no network or DB writes.

Usage: python3 tools/iranpro/hiddify_preflight.py /private/backup.json
Output contains counts only, never UUIDs, names, credentials, domains or key material.
A successful audit is NOT approval to replace any live core.
"""
import argparse
import collections
import decimal
import json
import sys
import uuid

SECTIONS = ("users", "admin_users", "domains", "proxies", "proxy_templates",
            "custom_proxies", "outbounds", "tls_store", "hconfigs")
TARGET_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "wireguard",
                    "hysteria", "hysteria2", "tuic"}

def valid_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value.lower()
    except (ValueError, AttributeError):
        return False

def nonnegative(value):
    try:
        if isinstance(value, decimal.Decimal):
            return value.is_finite() and value >= 0
        return type(value) is int and value >= 0
    except (ValueError, decimal.InvalidOperation):
        return False

def duplicates(rows, field):
    values = [r[field].lower() if field == 'uuid' else r[field]
              for r in rows if isinstance(r.get(field), str)]
    return len(values) - len(set(values))

def audit(data):
    errors = collections.Counter()
    if not isinstance(data, dict):
        return {"ok": False, "errors": {"not_an_object": 1}}
    sections = {}
    for key in SECTIONS:
        val = data.get(key)
        if not isinstance(val, list) or not all(isinstance(r, dict) for r in val):
            errors["invalid_section_" + key] += 1
        else:
            sections[key] = val
    if errors:
        return {"ok": False, "errors": dict(errors)}
    users, admins = sections["users"], sections["admin_users"]
    valid_admins = {a["uuid"] for a in admins if valid_uuid(a.get("uuid"))}
    for key, rows in (("users", users), ("admins", admins)):
        errors["invalid_" + key + "_uuid"] += sum(not valid_uuid(r.get("uuid")) for r in rows)
        errors["duplicate_" + key + "_uuid"] += duplicates(rows, "uuid")
    for a in admins:
        parent = a.get("parent_admin_uuid")
        if parent is not None and (not isinstance(parent, str) or parent not in valid_admins):
            errors["unknown_parent"] += 1
    owners = collections.defaultdict(collections.Counter)
    for u in users:
        owner = u.get("added_by_uuid")
        if not isinstance(owner, str) or owner not in valid_admins:
            errors["unknown_user_owner"] += 1
            continue
        for field in ("enable", "deleted", "is_active"):
            if type(u.get(field)) is not bool:
                errors["invalid_user_status"] += 1
        for field in ("usage_limit_GB", "current_usage_GB", "package_days"):
            if not nonnegative(u.get(field)):
                errors["invalid_user_quota_or_duration"] += 1
        if u.get("deleted") is True and (u.get("enable") is True or u.get("is_active") is True):
            errors["enabled_deleted_user"] += 1
        c = owners[owner]
        c["records"] += 1
        c["not_deleted"] += u.get("deleted") is False
        c["active_at_backup"] += u.get("is_active") is True
    enabled_proxies = [p for p in sections["proxies"] if p.get("enable") is True]
    protocol_counts = collections.Counter()
    for p in enabled_proxies:
        proto = p.get("proto")
        # Never echo arbitrary input strings.
        protocol_counts[proto if isinstance(proto, str) and proto in TARGET_PROTOCOLS else "legacy_or_other"] += 1
    errors = {k:v for k,v in sorted(errors.items()) if v}
    return {
        "ok": not errors,
        "safe_to_cutover": False,
        "errors": errors,
        "records": {k: len(v) for k,v in sections.items()},
        "user_states": {"deleted": sum(u.get("deleted") is True for u in users),
                        "enabled": sum(u.get("enable") is True for u in users),
                        "active_at_backup": sum(u.get("is_active") is True for u in users)},
        "owners": [{"index": n, "role": a.get("mode") if a.get("mode") in ("agent", "super_admin") else "other",
                    **{k: owners[a["uuid"]][k] for k in ("records", "not_deleted", "active_at_backup")}}
                   for n,a in enumerate(admins,1) if valid_uuid(a.get("uuid"))],
        "enabled_proxy_protocols": dict(protocol_counts),
        "duplicate_proxy_names": duplicates(sections["proxies"], "name"),
        "cutover_blockers": [
            "Require fresh DB snapshot and live generated configurations, not only backup templates.",
            "Preserve exact subscription endpoints, credential bindings, TLS/REALITY, listeners and front-door routing.",
            "Implement per-owner authorization and shared byte quota/reset semantics; deleted accounts stay deleted.",
            "Keep legacy core, Psiphon and Bonding operational until parity and live migration tests pass."
        ]
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup")
    args = parser.parse_args()
    try:
        with open(args.backup, encoding="utf-8") as f:
            data = json.load(f, parse_float=decimal.Decimal)
        result = audit(data)
    except (OSError, ValueError, UnicodeError, RecursionError, TypeError, KeyError):
        result = {"ok": False, "errors": {"unreadable_or_invalid_backup": 1}}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
