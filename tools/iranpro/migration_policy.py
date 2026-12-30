"""Offline release-candidate policy. Never modify production or original backup."""
import copy
from hiddify_stage import checked_data

def prepare(raw):
    source, _ = checked_data(raw)
    candidate = copy.deepcopy(source)
    for row in candidate["hconfigs"]:
        if row.get("key") == "mieru_enable":
            if type(row.get("value")) is not bool:
                raise ValueError("unexpected mieru flag")
            row["value"] = False
    for row in candidate["proxies"]:
        if row.get("proto") == "mieru":
            if type(row.get("enable")) is not bool:
                raise ValueError("unexpected mieru proxy flag")
            row["enable"] = False
    return candidate

def validate(raw, proposed):
    source, _ = checked_data(raw)
    expected = prepare(raw)
    if proposed != expected:
        raise ValueError("unexpected candidate changes; release refused")
    return {
        "ok": True,
        "offline_only": True,
        "safe_to_cutover": False,
        "user_records_preserved": len(source["users"]),
        "admin_records_preserved": len(source["admin_users"]),
        "domain_records_preserved": len(source["domains"]),
        "subscription_path_records_preserved": sum(
            r.get("key") == "proxy_path_client" for r in source["hconfigs"]
        ),
        "outbound_records_preserved": len(source["outbounds"]),
        "mieru_proxy_records_disabled": sum(
            p.get("proto") == "mieru" for p in proposed["proxies"]
        ),
        "other_records_unchanged": True,
    }
