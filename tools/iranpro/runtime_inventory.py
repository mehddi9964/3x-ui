#!/usr/bin/env python3
"""Read-only live inventory (aggregate counts). Do not output keys or UUIDs."""
import collections
import json
from pathlib import Path
import subprocess

ROOT = Path("/opt/hiddify-manager")
SERVICES = ("hiddify-panel", "hiddify-core", "hiddify-xray", "hiddify-haproxy",
            "hiddify-mysql", "hiddify-redis", "iranpro-bonding",
            "iranpro-reverse", "iranpro-xray", "x-ui")
KNOWN = {"vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria",
         "hysteria2", "tuic", "ssh", "naive", "mieru", "direct", "freedom",
         "blackhole", "socks", "mixed", "http", "dokodemo-door", "tunnel",
         "dns", "block", "selector", "urltest", "psiphon", "warp", "anytls"}
NETWORKS = {"tcp", "raw", "ws", "websocket", "grpc", "xhttp", "httpupgrade",
            "http", "h2", "quic", "kcp", "udp", "tls", "none", "reality"}

def run(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None

def state(unit):
    result = run(["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState",
                  "-p", "MainPID", "-p", "NRestarts"])
    props = dict(line.split("=", 1) for line in (result or "").splitlines() if "=" in line)
    return {k: props[k] for k in ("LoadState", "ActiveState", "MainPID", "NRestarts") if k in props}

def label(v, allowed):
    return v if isinstance(v, str) and v in allowed else "other"

def config_summary(path):
    if not path.is_file():
        return {"present": False}
    try:
        obj = json.loads(path.read_text())
        ins, outs = obj.get("inbounds", []), obj.get("outbounds", [])
        return {
            "present": True,
            "inbound_count": len(ins), "outbound_count": len(outs),
            "inbound_protocols": dict(collections.Counter(label(i.get("protocol", i.get("type")), KNOWN) for i in ins)),
            "outbound_protocols": dict(collections.Counter(label(i.get("protocol", i.get("type")), KNOWN) for i in outs)),
            "inbound_transports": dict(collections.Counter(label((i.get("streamSettings") or {}).get("network"), NETWORKS) for i in ins)),
            "client_entries": sum(len((i.get("settings") or {}).get("clients", [])) for i in ins),
        }
    except (OSError, ValueError, TypeError, AttributeError):
        return {"present": True, "parse_ok": False}

def count(sql):
    output = run(["mariadb", "-u", "root", "-Nse", sql, "hiddifypanel"])
    if output and output.strip().isdigit():
        return int(output.strip())
    return None

def main():
    before = {s: state(s) for s in SERVICES}
    result = {"services": before,
              "configs": {n: config_summary(ROOT / "generated" / n)
                          for n in ("xray.json", "hiddify-core.json")},
              "other_generated": {n: (ROOT / "generated" / n).is_file()
                                  for n in ("haproxy.cfg", "wireguard.conf", "telemt.toml")},
              "db_counts": {"users": count("SELECT COUNT(*) FROM `user`"),
                            "admins": count("SELECT COUNT(*) FROM admin_user"),
                            "domains": count("SELECT COUNT(*) FROM domain")},
              "safe_to_cutover": False}
    after = {s: state(s) for s in SERVICES}
    result["service_state_unchanged_during_inventory"] = before == after
    print(json.dumps(result, indent=2))
if __name__ == "__main__":
    main()
