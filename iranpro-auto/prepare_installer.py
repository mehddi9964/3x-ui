"""Generate the IranPro-only installer from the matching upstream installer.
Fail at build time if a required upstream anchor changes. No runtime patching.
"""
import pathlib
import sys

def prepare(source):
    def replace(old,new):
        nonlocal source
        if source.count(old)!=1:
            raise ValueError(f'Installer anchor changed: {old[:80]}')
        source=source.replace(old,new,1)
    replace('''    # Download resources
    if [ $# == 0 ]; then''','''    # IranPro local mode: refuse all upstream download paths.
    if [[ -z "${IRANPRO_LOCAL_BUNDLE:-}" || ! -f "$IRANPRO_LOCAL_BUNDLE" ||
          ! "${IRANPRO_BUNDLE_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]; then
        echo 'A verified IranPro bundle is required; run install-iranpro.sh.' >&2
        exit 1
    fi
    if [[ "${release}" != ubuntu && "${release}" != debian && "${release}" != armbian ]]; then
        echo 'This IranPro installer requires Debian/Ubuntu systemd.' >&2
        exit 1
    fi
    if [[ -e "$xui_folder" || -e /etc/x-ui || -e /etc/default/x-ui ]]; then
        echo 'Existing x-ui installation detected; refusing replacement.' >&2
        exit 1
    fi
    if ! cp -- "$IRANPRO_LOCAL_BUNDLE" "$archive"; then exit 1; fi
    tag_version="iranpro-${IRANPRO_BUNDLE_COMMIT}"
    # This installer never downloads the upstream panel or core.
    if false; then''')
    # Remove obsolete download code, not just unreachable branches.
    start=source.index('    # This installer never downloads the upstream panel or core.')
    end=source.index('    # Extract and verify the release archive in a staging directory BEFORE',start)
    source=source[:start]+'''    # Use only the scripts and service shipped in the verified bundle.
    local script_ref="$IRANPRO_BUNDLE_COMMIT"
    xui_script_temp="/usr/bin/x-ui-temp.$$"
    rm -f "${xui_script_temp}"

'''+source[end:]
    replace('''    # Stop x-ui service and remove old resources
''','''    # Require the matching core, assets and management script before copying.
    local bundle="${install_stage}/x-ui"
    if [[ "$(cat "$bundle/COMMIT")" != "$IRANPRO_BUNDLE_COMMIT" ]] ||
       ! is_nonempty_regular_file "$bundle/bin/xray-linux-$(arch)" ||
       ! is_nonempty_regular_file "$bundle/bin/geoip.dat" ||
       ! is_nonempty_regular_file "$bundle/bin/geosite.dat" ||
       ! is_nonempty_regular_file "$bundle/x-ui.sh" ||
       ! is_nonempty_regular_file "$bundle/x-ui.service.debian" ||
       ! is_nonempty_regular_file "$bundle/iranpro-auto/install.sh" ||
       ! "$bundle/bin/xray-linux-$(arch)" version | grep -F 'Xray 26.12.22' >/dev/null ||
       ! cp -- "$bundle/x-ui.sh" "$xui_script_temp"; then
        echo 'Invalid or incomplete IranPro bundle; installation aborted.' >&2
        exit 1
    fi

    # Stop x-ui service and remove old resources
''')
    replace('''    config_after_install || [[ $? != 2 ]] || {''','''    config_after_install || {''')
    replace('''        # If service file not found in tar.gz, download from GitHub
        if [ "$service_installed" = false ]; then
            echo -e "${yellow}Service files not found in tar.gz, downloading from GitHub...${plain}"''','''        # No upstream service fallback in the IranPro installer.
        if [ "$service_installed" = false ]; then
            echo 'Bundled systemd service installation failed.' >&2
            exit 1
            echo -e "${yellow}Service files not found in tar.gz, downloading from GitHub...${plain}"''')
    a=source.index('            echo -e "${yellow}Service files not found in tar.gz, downloading from GitHub...')
    z=source.index('        if [ "$service_installed" = true ]; then',a)
    source=source[:a]+'''        fi

'''+source[z:]
    replace('''            systemctl daemon-reload
            systemctl enable x-ui
            systemctl restart x-ui''','''            # Install the exact same candidate core into the isolated helper.
            bash "$xui_folder/iranpro-auto/install.sh" "$xui_folder/bin/xray-linux-$(arch)" || exit 1
            systemctl daemon-reload || exit 1
            systemctl enable x-ui || exit 1
            systemctl restart x-ui || exit 1
            sleep 3
            systemctl is-active --quiet x-ui || exit 1''')
    # A local bundle is mandatory; install_base must not run on accidental
    # direct invocation without a verified archive.
    replace('''echo -e "${green}Running...${plain}"
install_base
install_x-ui $1''','''[[ -n "${IRANPRO_LOCAL_BUNDLE:-}" && -f "$IRANPRO_LOCAL_BUNDLE" ]] || {
    echo 'Use install-iranpro.sh to verify and select the package.' >&2
    exit 1
}
echo -e "${green}Running IranPro bundle installer...${plain}"
install_base || exit 1
install_x-ui''')
    return source

if __name__=='__main__':
    source,dest=map(pathlib.Path,sys.argv[1:])
    dest.write_text(prepare(source.read_text()))
