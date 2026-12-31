#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $(id -u) = 0 ]] || { echo 'Run as root'; exit 1; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CORE=${1:-$HERE/../xray}
test -x "$CORE"
"$CORE" version | grep -F 'Xray 26.12.22' >/dev/null
LIB=/usr/local/libexec/iranpro-auto-peer
install -d -m 755 "$LIB"
install -d -m 700 /etc/iranpro-auto-peer
install -m 755 "$CORE" "$LIB/xray"
install -m 644 "$HERE"/{auto_peer,monitor,peer_router}.py "$LIB/"
install -m 644 "$HERE/iranpro-auto-peer@.service" /etc/systemd/system/
systemctl daemon-reload
echo 'Installed isolated automatic Reverse helper; no panel or existing routes restarted.'
