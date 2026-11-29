# M8.5 persistent Android tunnel operations

This report covers the real Honor Play4T Pro cutover and the observed field tests. The release status is **CONDITIONAL_PASS** for the persistent connector and **HOLD** for formal release. It does not change the frozen server or Windows candidate.

## Topology and the cutover

Windows uses the public HTTPS license hostname with system trust. Cloudflare terminates the public TLS session, rejects cleartext traffic at the edge, then reaches a phone-side connector over outbound HTTP/2. The connector verifies the independent private gateway CA and SNI. The V2 gateway remains on loopback and forwards only the four approved license API routes. The origin, diagnostics, database, SSH and metrics remain private. USB preserves independent strict-TLS readiness and maintenance access.

Verify the temporary connector and its exact timer PID before stopping them. Wait for both to exit; never start a second connector over an existing instance. Preserve the existing DNS record, tunnel credentials, signing identity, gateway and database. After runit takes over, check connector readiness, count edge connections, and verify public HTTPS route rejection and independent USB HTTPS. Keep tunnel credentials out of archives and GitHub.

## Phone operations

The installed controller is `~/.cloudflared/chezhi-m84/managed-v1/tunnelctl`. Run only the following operator commands:

| Command | Function |
| --- | --- |
| `start`, `stop`, `restart` | Serialized connector lifecycle. An already supervised start leaves the original PID in place. |
| `status`, `health`, `diagnose` | Process state, strict local TLS readiness, and limited metrics. Degraded health does not imply permission to change trust or restart the origin. |
| `backup` | Existing source-side managed database backup, including its own lock and verification. |
| `rollback` | Stops the connector and disables the matching M8.5 boot entry. Gateway, origin, database, DNS and USB remain available in their existing scopes. |

The M8.5 Boot hook queues a background dependency check and returns so the existing source hook can start its foreground supervisor. Dependency readiness is checked before starting the connector. A manual Boot hook invocation is only a smoke test; the broadcast and post-unlock recovery require an observed reboot. The periodic health sample is updated atomically every 30 seconds. svlogd rotates at 1 MiB with five archived logs retained. Configuration validation is fail-closed and pins the reviewed ingress configuration. Use the actual archive and deployed configuration digests from the local handoff.

To roll forward after rollback, verify the archived boot hook, restore only that hook, then run `start` and `health`. If the public hostname itself must be decommissioned, stop the connector before separately removing the exact Cloudflare DNS record. Keep the original gateway TLS rollback point and the independent USB fallback. Do not clear the database, signing keys or cached desktop identity.

## Observed and pending

- Passed: temporary timer retirement, duplicate protection, scoped process-crash recovery under runit, log rotation, short locked/screen-off operation, controlled rollback/rearm, strict USB readiness, and full decoding and digest verification of the existing database backup.
- Public concurrency: three batches of three bounded requests. Two batches produced one HTTP 503 admission rejection each. The third batch was handled within the limit.
- Boot entry installed and manually verified. Cold boot and Wi-Fi disconnect/reconnect await separate action approval. This run did not exercise forced Android process cleanup or deep Doze.
- A fixed Windows SDK public renewal and foreign-device probe was built. Results await interactive synthetic-card issuance. The application’s actual auto-renew timer requires an active session; no campus authentication session was started. Expiry and restart with newly persisted authorization remain unverified. The supported native expiry unit is days; no system clock or production card data was changed.
- App/server baseline `63c3ab685703166e85212c7eda5eb24393389da6`. Windows baseline `1e1de176f6dcbe781c57d75e0059afcef96f0ec1`. Existing M8.4 evidence is linked in the PR audit. The final M8.5 24/72-hour run is pending.

## Future management panel contract

This is a design, not a deployed API. Use device-private IPC with filesystem protection and peer authentication; do not add a public listener. Expose a fixed operation enum and bounded typed result. Read-only status/health/diagnosis and operator-only start/stop/restart/backup/rollback are distinct capabilities. Serialize state changes and log operation ID, actor, outcome and time without secrets. The dispatcher maps each enum to a fixed executable and argument vector, never a shell command, user-provided path, arbitrary argument or environment. Raw logs, private keys, credentials, arbitrary URLs and command execution are outside the contract. A separate Android app UID needs a separately reviewed authenticated bridge.
