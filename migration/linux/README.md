# Native Linux V12 target adaptation (L1)

Baseline: M14 main 1fa64e20a719f6073d9fe8840ffeadd9f342df32, main CI 13/13. User-approved target: Guangzhou Ubuntu 24.04, nominal 2 vCPU / 2 GiB / 40 GiB. Existing phone V11 remains primary until a separately approved maintenance window. No public ingress, DNS changes, service installation, database migration or paid resources authorized by this candidate.

## L1 — read-only preflight and native candidate
Run `python3 migration/linux/preflight.py` as a normal authorized SSH user. It returns only bounded typed hardware/dependency/port readiness information, no IPs, passwords, full command lines or raw logs. Nonzero/HOLD is expected on a fresh VM without native PostgreSQL 18 and other tools. It does not install anything. Conservative initial thresholds: 2 CPUs, 1.5 GiB visible RAM, 768 MiB MemAvailable, 10 GiB root free. These are preliminary gates, not measured capacity guarantees. Native PG18 tools expected under /usr/lib/postgresql/18/bin; no PG17-to-18 in-place upgrade. Actual Ubuntu release, disk layout, quotas, package provenance, connection and TLS/Access capability must be separately checked. Root free is not a guarantee about a separate data mount. Port check only covers current TCP listeners, not firewall or bind races.

Linux CI creates a matched amd64 origin, V2 gateway, management gateway and native POSIX getaddrinfo helper resolve-jwks (mode 0700 after install). Existing admin verifier requires this adjacent helper even on Linux. It retains the exact host/TLS/issuer/audience/email and application role checks; do not remove Access verification to accommodate deployment. The candidate includes portable M14 scripts and reviewed SQL grants, not the Termux-only controller scripts. No secret files or test receipts. Verify entire artifact digest and SHA256SUMS independently before use. It is unsigned, not a production installer.

## Remaining gates
L2: native service account and systemd orchestration, PG18 loopback cluster/permissions, V12-aware backup timers and Linux M9 collector; verify resource bounds and lifecycle on disposable Ubuntu.
L3: disposable V11 database restore with exact existing signing/lease scope, V12 migration and independent M14 recovery; prove existing client compatibility.
L4: preflight actual Aliyun machine and domain/ICP/traffic billing/ingress requirements; authorize deployment of isolated candidate only. No existing DNS change.
L5: approve cutover, quiesce all old writers, verify final source backup, restore/migrate target, validate identity and preserve client signing trust (no improvised key replacement), verify complete independent recovery, switch existing approved ingress exactly once. Never run old and new writable origins against divergent copies. Fail forward after committed V12; retain V11 frozen rollback material without overwriting newer writes.

Keep the Windows client protocol and approved V5 layout unchanged. Do not start unrelated work or duplicate phone V12 migration. No automatic failover, purge or signing. See migration/card-reveal/PRODUCTION-HANDOFF.md and M14-PAIRED-BACKUP.md for invariant requirements.
