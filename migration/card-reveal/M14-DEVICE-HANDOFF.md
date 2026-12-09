# M14.7 device handoff — candidate only

M14.1–M14.6 engineering acceptance: 9b2395e, 18/18. PASS PAIRED_LIFECYCLE in PG18 job 148208626366. This is not phone acceptance or migration authorization.

## Unified unsigned candidate
The M14 artifact contains Android ARM64 origin and both gateways, Linux amd64 receiver executable, explicit phone and receiver script directories, reviewed grants, documentation and exact commit/checksums. Verify the CI source commit, independently obtained artifact digest and every SHA256SUMS entry. No stable release signature is supplied. Never extract over an installed tree. Do not use the same-schema M10 upgrade to migrate V11 to V12. Preserve existing V11 service until a separately approved maintenance window.

## Device preflight (read-only)
Record real Android/ABI, Termux Python version (3.10+), OpenSSL 3, age availability, native PG18 tools, private storage capacity, actual launch paths and protected file modes. Verify current binary/controller hashes, runit, TLS, four public routes, authorized management login, schema, and existing backup restoration evidence without printing credentials. USB route must be explicitly authorized and usable. No public SSH, new listener or paid service is required. If any item unknown, HOLD.

## Approved maintenance order
Follow PRODUCTION-HANDOFF.md for stopped migration. Freeze exact installed launch scripts and key material, preserve verified V11 backup, validate a disposable clone. Do not downgrade a committed V12 schema. Before reopening writes, create and independently restore a V12 pair. Keep independent copies of vault key and age identity on the receiver; never put the receipt private signing key on the phone. Keep V2/Tunnels unchanged unless a verified incompatibility requires separate approval.

## Independent status sampler
After V12 and matched controller changes are accepted, place paired-status-watch.py, paired-status.py, paired-retention.py and paired-transfer.py in a new reviewed private code directory, all 0700. Do not overwrite a running collector. The existing M9 directory is 0700. Optional receipt configuration is fixed at ~/.chezhi-m9/paired-trust/receipt-ed25519.pub and receipt-public-sha256 (64 lowercase hex + newline); both 0600, independently provisioned, and ~/.chezhi-m9/paired-receipts (0700). If any of these three exists, all must be valid. Only public key and signed receipt pairs belong on phone. No automatic receipt installation.

Run once with the installed Termux Python and the reviewed script:
  python3 <reviewed-code>/paired-status-watch.py once
After local success, configure a separate runit service via the existing approved controller procedure, executing:
  python3 <reviewed-code>/paired-status-watch.py watch
Use bounded svlogd rotation and TERM only for its own child. Keep existing M9 collector and backup loop. Successful interval 300s after scan; HOLD retry 60s; each scan bounded 600s, UI expires observation after 20min. Lock contention is HOLD, not backup failure. Verify actual CPU, memory, wall time and storage; adjust cadence only with explicit evidence. No automated retirement or purge; they remain operator-only.

## USB transfer and receiver
Export only encrypted age ciphertext from a verified pair. Existing USB/private transfer remains the handoff; do not expose Termux private keys to Android shared storage. Independently record exact ciphertext and manifest digests; use paired-sync.py with a verified private queue, then paired-transfer.py receive and paired-restore.py on Linux/WSL with protected encrypted scratch and native PG18. Verify authorization/reveal and independent key custody before paired-receipt.py. Only signed receipt JSON/signature return to phone. Actual acquisition of bytes over USB remains manual until device-specific transport is verified; no fabricated ADB access or automatic receipt issuer.

## Device acceptance and HOLD
1. Match frozen binaries, scripts and hashes; verify V12 catalog, keys, grants and loopback addresses.
2. Create actual pair, verify same-day no duplicate, interrupt only disposable fixture before any actual production cleanup.
3. Transfer over authorized USB, verify exact independent custody, restore disposable DB and authorization/reveal. Sign only real observed results.
4. Verify owner-only read-only V5 panel, sample expiry, invalid receipt and no-secret output. Measure resource impact.
5. Verify boot/restart only in approved maintenance. Do not run destructive purge on real production as a test. Report pending actual free-space reclamation separately.
6. Verify old Windows client's previously accepted activation flows without disrupting its connection outside approval.
No phone PASS without actual evidence. No production authorization conveyed by this package.
