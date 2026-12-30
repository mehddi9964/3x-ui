# IranPro migration from Hiddify

Status: preflight only. No live-server installer or converter is ready.

Run locally on a private host:
```sh
python3 tools/iranpro/hiddify_preflight.py /private/backup.json
```
Never commit backups, rendered configs, private keys, credential lists or database dumps.

## Required invariants
- Original account UUID and protocol-specific credentials; source subscription URL and formats remain valid. Preserve domain, SNI, path, port, transport, TLS and REALITY key material. IDs are not emails; use an explicit stable mapping, not display names. Hiddify proxy definitions are not necessarily independent Xray listeners.
- Preserve user enabled and deleted states, start date (including unset activation), package duration, quota, usage, reset schedule and admin owner. Hiddify exports usage in GiB (2^30 bytes), not decimal GB; exact byte values and current counters require a consistent database snapshot. Shared quota must not multiply across inbounds. Do not silently interpret source zero quota as unlimited.
- Keep admin role, parent, capabilities and quotas; implement server-side authorization on every read/write/API operation and test direct-object access across agents. A 3x-ui panel login is not automatically equivalent to a Hiddify agent. Credentials absent from backup require secure account setup, not fabricated passwords.
- Preserve historical deleted records without recreating usable clients. Do not map duplicate proxy display names to the same identity.
- Preserve legacy Hiddify subscription and data-plane adapters behind existing HAProxy until protocol and accounting parity. Preserve non-Xray services and Psiphon/Bonding metering; do not share production listener ports or start two quota authorities.
- Build and run the fork separately on unused loopback/admin ports and a new database. Import a fresh encrypted source snapshot into a shadow environment, not into the running DB. Validate all source-to-target associations and all protocol/link cases before allowing writes.
- Cutover requires deliberate approval, verified rollback, consistent final usage delta, health checks and canary traffic. Do not claim universal zero downtime for an in-place core replacement; prefer retaining established listeners and gradually transitioning new connections. Leave legacy services intact until independently verified.

## Next implementation stages
1. Inspect runtime-generated Xray, Hiddify core, HAProxy and other enabled service configs, live database schema, and subscription outputs privately; determine which settings are live rather than template-only.
2. Implement source reader and shadow importer with transactional mapping; verify account/customer/owner and quota invariants.
3. Add 3x-ui management UI and scoped agents with explicit permissions; preserve subscription APIs via compatibility adapter.
4. Integrate and test Psiphon and Bonding independently; verify live accounting without duplicate charges.
5. Exercise a separate staging instance, rollback rehearsal and end-to-end migration checks before activating production.
