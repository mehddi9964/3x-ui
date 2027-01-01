# Reverse Auto candidate (not a production release)

One service instance and independent root-only state per Hiddify pairing, up to ten
profiles. Pairing API tokens are never logged or shown again in the list. Hiddify
superadmin creates a dedicated pairing (one-time token) scoped to a single hostname,
two dedicated portal ports, and one exact Psiphon tag or explicit Direct. Use HTTPS and valid public DNS.
In 3x-ui select **Reverse**; enter the tunnel hostname, dedicated API URL and
`pair_id.token` (or paste the full one-time pairing link), and an enabled local
Inbound. Do not enter a master Hiddify admin API key.

Prerequisites: candidate binaries built from the matching branches for each CPU,
Python 3, curl, systemd, Xray 26.12.22. Portal ports must be free and reachable
from Hiddify. Existing panel TLS cert/key must match the tunnel hostname and be
publicly trusted to test H2/H3; UDP must reach the H3 listener. The helper does
not open firewalls, modify DNS/CDN, or replace certificates. WS uses VLESS
encryption; H2/H3 require verified TLS. H3 is tested by a successful actual
reverse probe, not an HTTP upgrade or TCP port check.
 
Each lane generates its own UUID and matched encryption keys, provisions only
its own remote profile, and performs five authenticated round-trip probes, fixed
Google HTTPS 204 through the selected egress, and an authenticated 8 MiB upload
and 8 MiB download. Eligibility: >=3/5 probes, HTTPS success, both speed results.
Score: 50% reliability, 30% relative symmetric throughput, 20% relative median
RTT. Health rechecked; speed is re-tested manually or in at most two automatic recovery attempts for a lane without an initial measurement. A 15% score advantage avoids oscillation, loss of health
fails over only to a verified candidate. No verified path means no direct
fallback. The runtime overlay targets the selected native lane (not the older TCP-only relay). Direct enables user UDP only after two real STUN round-trips through that lane; a failed test keeps UDP denied. Psiphon is TCP-only: no hybrid or direct fallback. H3 transport and user UDP are independent. Changing a selected native port or its UDP capability reloads the production core; hysteresis limits churn.

After the first successful test, an atomically written route overlay matches only
the existing local Inbound database ID, tag and port. It is merged at runtime
without altering the stored template or client database. The panel's existing
candidate verification and reconcile mechanism applies it. The status shows
whether the running core actually contains the rule. For existing users this
switch is deliberate; test on a separate inbound first.

Candidate installation (do not run until current versions/architecture, available
ports, backup, and CI result are checked):
* On Iran, download the matching 3x-ui candidate artifact, verify SHA256SUMS,
  back up the panel database and binary, and install the matching candidate in
  the existing panel installation using its normal upgrade procedure.
  Install the helper from the same artifact: `bash iranpro-auto/install.sh ./xray`.
* On foreign Hiddify, verify the matching ARM64/AMD64 core artifact and existing
  pinned panel revision. Apply the reviewed admin overlay, matching UI artifact,
  and `bash tunnel-v2/install.sh foreign ./xray .`. Install the root panel API
  using existing `install-panel-api.sh`; enable only the V2 reconcile timer.
* On error or rollback: in Reverse press **برگشت Rule** and wait until
  "Rule active" is false before stop. Stop attempts to stop its exact remote
  lanes. If remote stop is pending, revoke its key in Hiddify. Never remove or
  replace production Xray before verifying the previous routing is restored.
  Existing template and database were never overwritten by this feature.
* Restore original panel files/binaries and backed-up configuration if the
  candidate build cannot run. Do not delete the previous working deployment.

CI/loopback tests are not real inter-server benchmarks. Run the UI from the two
actual servers to obtain those numbers. Do not use a local benchmark as proof of
Internet connectivity. API/provisioning failures are isolated from existing users.

## Migrating live manual fixes

Back up the panel database, generated config, helper and /etc/iranpro-auto-peer.
A matching helper and panel build are needed for native UDP overlays. Restore
both components together on rollback. Restart each existing auto-peer instance
only in a maintenance window, one at a time; the stored VLESS links and keys
are preserved. The next verification rewrites an armed overlay to its selected
native lane. Existing disarmed profiles stay disarmed, including installations
with manual `iranpro-ws-udp` rules in the template. Do not rearm until the
manual rule's ownership and rollback have been reviewed. Do not delete the
manual rule blindly; no automatic edits to existing database templates occur.

After migration, test TCP and UDP using an actual client of the selected inbound,
not only its local SOCKS lane. Verify the public egress IP and country, including
IPv6 if enabled. A Direct server has one intended egress, but its provider/NAT
may change its public IP; Psiphon cannot guarantee a fixed IP. A country tag
is not an IP pin. Do not mix Direct UDP with Psiphon TCP.
