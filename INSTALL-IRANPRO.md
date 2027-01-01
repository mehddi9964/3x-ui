# IranPro one-command fresh installation

The release bundle includes the panel and the **exact same compiled Xray core**
for both the normal x-ui runtime and the dedicated Reverse Auto service.
The package also contains GeoIP/GeoSite data, the matching panel management
script and systemd service. Builds are native AMD64 and ARM64.

On the `iranpro-reverse-udp-stable` branch, run the **IranPro clean native
panel build** workflow with `publish_release=true` to publish a versioned
release only after both matrix jobs pass. Do not edit the released assets.
The install command, for a **fresh** Ubuntu/Debian/Armbian systemd server:

```bash
curl -fsSL https://raw.githubusercontent.com/mehddi9964/3x-ui/iranpro-reverse-udp-stable/install-iranpro.sh -o /tmp/install-iranpro.sh
sudo bash /tmp/install-iranpro.sh
```

The installer selects a completed published IranPro release, detects the CPU,
verifies the GitHub asset SHA-256 digest and archive commit, refuses incomplete
or unsafe archive members, then runs the matching packaged installation script.
No original MHSanaei panel or Xray executable is downloaded. The ordinary
3x-ui setup prompts (database, port, account and TLS) are retained. The isolated
Reverse helper and scoped systemd write path are installed before the panel starts.
Both Xray executable copies must match. No tunnel is enabled until configured.

Add `--tag iranpro-<40-character-commit>` to install a particular version,
or `--check-only` to download and validate without installing. This requires
public access to the release assets and GitHub API. For private repositories,
download a matching bundle through authorized GitHub access first; this public
bootstrap intentionally does not collect or request credentials.

**Existing panels:** the fresh installer refuses an existing service or state
directory. Do not run it to update existing installations; use the reviewed
database-backed upgrade from the Reverse Auto README. Existing custom
Xray assets, databases, inbounds and users must be preserved during upgrade.
The package does not include the optional MTProto sidecar. The upstream 3x-ui
management menu and web updater may replace the fork with upstream software;
do not use them to update an IranPro installation. Use a matching reviewed
IranPro release instead.
