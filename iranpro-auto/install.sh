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
install -m 644 "$HERE"/{auto_peer,monitor,peer_router,v3,network_v3}.py "$LIB/"
install -m 644 "$HERE/iranpro-auto-peer@.service" /etc/systemd/system/
# The 3x-ui service uses ProtectSystem=full. Grant write access only to
# the dedicated root-owned Auto state, not /etc or the whole filesystem.
if systemctl cat x-ui.service >/dev/null 2>&1; then
    install -d -m 755 /etc/systemd/system/x-ui.service.d
    DROP=/etc/systemd/system/x-ui.service.d/90-iranpro-auto-peer.conf
    TMP=$(mktemp /etc/systemd/system/x-ui.service.d/.iranpro-auto-XXXXXX)
    printf '[Service]\nReadWritePaths=/etc/iranpro-auto-peer\n' > "$TMP"
    chmod 644 "$TMP"
    mv -f "$TMP" "$DROP"
fi
systemctl daemon-reload
echo 'Installed isolated automatic Reverse helper; no panel or existing routes restarted.'

