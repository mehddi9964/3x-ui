#!/usr/bin/env bash
# Run from repository root in native build CI.
set -Eeuo pipefail
umask 022
ARCH=${1:?architecture}
COMMIT=${2:?commit}
[[ "$ARCH" == amd64 || "$ARCH" == arm64 ]]
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]]
test "$(cat candidate/COMMIT)" = "$COMMIT"
sha256sum --strict -c candidate/SHA256SUMS
candidate/xray version | grep -F 'Xray 26.12.22' >/dev/null
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
DIR="$WORK/x-ui"
install -d -m 755 "$DIR/bin" "$DIR/iranpro-auto"
install -m 755 candidate/x-ui "$DIR/x-ui"
install -m 755 candidate/xray "$DIR/bin/xray-linux-$ARCH"
# Obtain only data assets from the pinned upstream distribution. The actual
# executable in the bundle is built from the fork's pinned core dependency.
curl --proto '=https' -fL --retry 5 --connect-timeout 15 --max-time 300 \
  https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip \
  -o "$WORK/assets.zip"
unzip -j "$WORK/assets.zip" geoip.dat geosite.dat -d "$DIR/bin"
test -s "$DIR/bin/geoip.dat"
test -s "$DIR/bin/geosite.dat"
install -m 755 x-ui.sh "$DIR/x-ui.sh"
install -m 644 x-ui.service.debian "$DIR/x-ui.service.debian"
python3 iranpro-auto/prepare_installer.py install.sh "$DIR/iranpro-installer.sh"
chmod 755 "$DIR/iranpro-installer.sh"
install -m 755 iranpro-auto/install.sh "$DIR/iranpro-auto/install.sh"
install -m 644 iranpro-auto/{auto_peer,monitor,peer_router,v3,network_v3}.py "$DIR/iranpro-auto/"
install -m 644 iranpro-auto/iranpro-auto-peer@.service "$DIR/iranpro-auto/"
printf '%s\n' "$COMMIT" > "$DIR/COMMIT"
OUT="iranpro-xui-linux-$ARCH.tar.gz"
tar -C "$WORK" -czf "$OUT" x-ui
sha256sum "$OUT" > "$OUT.sha256"

