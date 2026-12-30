#!/usr/bin/env python3
"""Build a DISABLED 3x-ui inbound import candidate from a matching Hiddify live snapshot.

No server calls, no changes to running services. Only supports the audited VLESS/WS
gateway case. This is not a full migration nor an activation script.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import sys
import uuid

from hiddify_preflight import audit
from hiddify_stage import checked_data, MAX_SOURCE

def canonical_uuid(v):
    if not isinstance(v, str):
        raise ValueError("invalid UUID")
    return str(uuid.UUID(v))

def plan(raw_snapshot, config):
    data, report = checked_data(raw_snapshot)
    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list) or not inbounds:
        raise ValueError("missing inbounds")
    # Keep one shared quota authority in Hiddify. Do not generate multiple
    # native quota copies. This audited topology has one Xray gateway only.
    if len(inbounds) != 1:
        raise ValueError("unsupported topology")
    ib = inbounds[0]
    if ib.get("protocol") != "vless":
        raise ValueError("unsupported protocol")
    if (ib.get("streamSettings") or {}).get("network") not in ("ws", "websocket"):
        raise ValueError("unsupported transport")
    port = ib.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("unsupported port")
    if not isinstance(ib.get("listen"), str) or not ib["listen"]:
        raise ValueError("missing listen address")
    if not isinstance(ib.get("tag"), str) or not ib["tag"]:
        raise ValueError("missing tag")
    settings = copy.deepcopy(ib["settings"])
    if not isinstance(settings.get("clients"), list):
        raise ValueError("missing client roster")
    accounts = {canonical_uuid(u["uuid"]): u for u in data["users"]}
    enabled = {k for k,u in accounts.items() if u["is_active"] is True}
    seen = set()
    for c in settings["clients"]:
        uid = canonical_uuid(c["id"])
        if uid not in enabled or uid in seen or c.get("email") != c["id"]:
            raise ValueError("client roster mismatch")
        seen.add(uid)
        # 3x-ui's own management record intentionally cannot activate a
        # migrated user or issue native subscription links during staging.
        c.update(enable=False, subId=uid, totalGB=0, expiryTime=0, limitIp=0)
    if seen != enabled:
        raise ValueError("roster changed; refresh snapshots consistently")
    dto = {
        "remark": "IranPro Hiddify gateway (disabled candidate)",
        "enable": False,
        "excludeFromSub": True,
        "up": 0, "down": 0, "total": 0, "expiryTime": 0,
        "trafficReset": "never",
        "listen": ib["listen"], "port": port, "protocol": ib["protocol"],
        "tag": ib["tag"], "settings": settings,
        "streamSettings": copy.deepcopy(ib["streamSettings"]),
        "sniffing": copy.deepcopy(ib.get("sniffing", {}))
    }
    # Keep the original credentials separately unchanged; candidate-only
    # management fields above are deliberately not authoritative quota data.
    return dto, {
        "ok": True, "safe_to_cutover": False, "native_candidate_disabled": True,
        "matched_active_xray_clients": len(seen),
        "snapshot_user_records": len(accounts),
        "quota_authority": "Hiddify",
        "legacy_subscription_authority": "Hiddify"
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot")
    parser.add_argument("generated_xray_config")
    parser.add_argument("new_private_directory")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        with open(args.snapshot, "rb") as f:
            raw = f.read(MAX_SOURCE + 1)
        if len(raw) > MAX_SOURCE:
            raise ValueError("snapshot too large")
        with open(args.generated_xray_config, encoding="utf-8") as f:
            config = json.load(f)
        dto, report = plan(raw, config)
        root = Path(args.new_private_directory)
        root.mkdir(mode=0o700)
        try:
            with (root / "disabled-inbound.json").open("x", encoding="utf-8") as f:
                json.dump(dto, f, indent=2)
        except Exception:
            (root / "disabled-inbound.json").unlink(missing_ok=True)
            root.rmdir()
            raise
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, AttributeError):
        report = {"ok": False, "safe_to_cutover": False,
                  "error": "candidate refused: incompatible topology or inconsistent snapshot"}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
