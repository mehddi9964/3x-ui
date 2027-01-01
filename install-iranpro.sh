#!/usr/bin/env bash
# Install only a verified IranPro release, never the upstream 3x-ui binary.
# A fresh Ubuntu/Debian systemd installation is the supported scope.
set -Eeuo pipefail
umask 077
REPO=mehddi9964/3x-ui
API="https://api.github.com/repos/$REPO"
TAG=""
CHECK=0
while (($#)); do
    case "$1" in
        --tag) [[ $# -ge 2 ]] || exit 2; TAG=$2; shift 2 ;;
        --check-only) CHECK=1; shift ;;
        *) echo "Usage: sudo bash install-iranpro.sh [--tag iranpro-COMMIT_SHA] [--check-only]" >&2; exit 2 ;;
    esac
done
[[ -z "$TAG" || "$TAG" =~ ^iranpro-[0-9a-f]{40}$ ]] || { echo "Invalid IranPro release tag" >&2; exit 2; }
case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "Only AMD64 and ARM64 are supported" >&2; exit 1 ;;
esac
for cmd in curl python3 tar sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Install the prerequisite $cmd first." >&2; exit 1; }
done
if (( ! CHECK )); then
    [[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
    source /etc/os-release
    [[ "$ID" == ubuntu || "$ID" == debian || "$ID" == armbian ]] || { echo 'Ubuntu/Debian/Armbian with systemd required.' >&2; exit 1; }
    command -v systemctl >/dev/null
    [[ -d /run/systemd/system ]] || { echo 'systemd is required.' >&2; exit 1; }
    for p in /usr/local/x-ui /etc/x-ui /etc/default/x-ui /usr/bin/x-ui /etc/iranpro-auto-peer /usr/local/libexec/iranpro-auto-peer; do
        [[ ! -e "$p" && ! -L "$p" ]] || { echo "Existing installation detected ($p); use a reviewed upgrade, not this fresh installer." >&2; exit 1; }
    done
    if systemctl cat x-ui.service >/dev/null 2>&1; then
        echo 'Existing x-ui unit detected; refusing to replace it.' >&2; exit 1
    fi
    # Do not let inherited installer defaults relocate the fresh installation.
    [[ -z "${XUI_MAIN_FOLDER:-}" && -z "${XUI_SERVICE:-}" && -z "${XUI_DB_FOLDER:-}" && -z "${XUI_BIN_FOLDER:-}" ]] || { echo 'Unset custom XUI installation paths first.' >&2; exit 1; }
fi

WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
curl_args=(--proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 300)
if [[ -n "$TAG" ]]; then
    ENDPOINT="$API/releases/tags/$TAG"
else
    ENDPOINT="$API/releases?per_page=100"
fi
curl "${curl_args[@]}" "$ENDPOINT" -o "$WORK/releases.json"
# Select the newest completed published IranPro release that has both assets.
# Require the content digest GitHub records for the exact archive.
python3 - "$WORK/releases.json" "$TAG" "$ARCH" > "$WORK/selection" <<'PY'
import json,re,sys
data=json.load(open(sys.argv[1])); wanted=sys.argv[2]; arch=sys.argv[3]
rows=data if isinstance(data,list) else [data]
rows=sorted(rows,key=lambda r:r.get('published_at') or '',reverse=True)
for r in rows:
    tag=r.get('tag_name','')
    if not re.fullmatch(r'iranpro-[0-9a-f]{40}',tag) or (wanted and tag!=wanted) or r.get('draft') or r.get('prerelease') or not r.get('published_at'):continue
    assets={a.get('name'):a for a in r.get('assets',[]) if a.get('state')=='uploaded'}
    name=f'iranpro-xui-linux-{arch}.tar.gz'
    if any(f'iranpro-xui-linux-{a}.tar.gz' not in assets for a in ('amd64','arm64')):continue
    asset=assets[name]; digest=asset.get('digest') or ''
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest):continue
    url=f'https://github.com/mehddi9964/3x-ui/releases/download/{tag}/{name}'
    if asset.get('browser_download_url')!=url:continue
    print(tag);print(url);print(digest.split(':')[1]);break
else:
    raise SystemExit('No verified published IranPro bundle found. Build and publish both CPU packages first.')
PY
mapfile -t SELECTED < "$WORK/selection"
[[ ${#SELECTED[@]} == 3 ]] || exit 1
TAG=${SELECTED[0]}
COMMIT=${TAG#iranpro-}
ARCHIVE="$WORK/iranpro-xui-linux-$ARCH.tar.gz"
echo "Selected $TAG ($ARCH)"
curl "${curl_args[@]}" "${SELECTED[1]}" -o "$ARCHIVE"
printf '%s  %s\n' "${SELECTED[2]}" "$ARCHIVE" | sha256sum --strict -c -
# Only accept regular files and directories within the expected top-level tree.
# Read the installer from the checksummed archive without extracting anything as root.
python3 - "$ARCHIVE" "$COMMIT" "$ARCH" "$WORK/installer.sh" <<'PY'
import pathlib,sys,tarfile
archive,commit,arch,out=sys.argv[1:]
with tarfile.open(archive,'r:gz') as t:
    members=t.getmembers(); files={}
    for m in members:
        p=pathlib.PurePosixPath(m.name)
        if p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0]!='x-ui' or not (m.isfile() or m.isdir()):
            raise SystemExit('Invalid or unsafe bundle member')
        key=str(p)
        if key in files:raise SystemExit('Duplicate bundle member')
        files[key]=m
    required=['x-ui/x-ui','x-ui/bin/xray-linux-'+arch,'x-ui/bin/geoip.dat','x-ui/bin/geosite.dat','x-ui/x-ui.sh','x-ui/x-ui.service.debian','x-ui/iranpro-auto/install.sh','x-ui/iranpro-auto/auto_peer.py','x-ui/iranpro-auto/monitor.py','x-ui/iranpro-auto/peer_router.py','x-ui/iranpro-auto/iranpro-auto-peer@.service','x-ui/COMMIT','x-ui/iranpro-installer.sh']
    if any(p not in files or not files[p].isfile() or files[p].size<=0 for p in required):raise SystemExit('Incomplete IranPro bundle')
    if t.extractfile(files['x-ui/COMMIT']).read().decode().strip()!=commit:raise SystemExit('Bundle commit mismatch')
    script=t.extractfile(files['x-ui/iranpro-installer.sh']).read()
    pathlib.Path(out).write_bytes(script)
PY
if (( CHECK )); then
    echo "IRANPRO BUNDLE VERIFIED — no installation performed"
    exit 0
fi
# Explicitly pass the checked archive to the matching installer inside the bundle.
# Install prerequisites needed by the Reverse helper.
if ! command -v openssl >/dev/null || ! command -v ip >/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends openssl iproute2
fi
IRANPRO_LOCAL_BUNDLE="$ARCHIVE" IRANPRO_BUNDLE_COMMIT="$COMMIT" bash "$WORK/installer.sh"
systemctl is-active --quiet x-ui
cmp -s "/usr/local/x-ui/bin/xray-linux-$ARCH" /usr/local/libexec/iranpro-auto-peer/xray
echo "IRANPRO PANEL AND MATCHING XRAY CORE INSTALLED"
