# V12 deployment handoff — stopped maintenance only

Status: candidate; no permission to touch production is conveyed by this file.
This is the final engineering-to-device handoff, not an automatic installer.

## Freeze / preflight

- Confirm PR #31 approved exact HEAD, all required jobs passed, main CI after
  merge, and reviewed Android ARM64 server + matching private admin gateway
  + controller scripts with independent hashes. Do not use unsigned artifacts
  without explicit local operator trust. Inspect the actual installed versions,
  script hashes, service config, existing signing/TLS keys, feature flags,
  database mode/schema, private bind addresses, storage and recovery space.
- Verify real migrator/runtime roles (including SET ROLE), protected DSN files,
  backups and actual phone startup chain. Repository staging.sh is a reviewed
  launch adapter; the installed phone may have additional local configuration.
  Preserve all existing TLS, origin, lease/signing, projection and boot settings.
- Exercise a disposable clone of V11 with the candidate, native dump/restore,
  independent vault archive, wrong key, missing records, committed/uncommitted
  interruption and refusal by the old binary. Do not use a live production DB
  for destructive tests. No secret or complete card value in evidence.

## Approved maintenance only

1. Obtain explicit maintenance authorization. Quiesce every origin writer and
   cooperating supervisor, disable scheduled restart/boot under reviewed locks,
   retain frozen binary/config pair and verified protected V11 backup. Keep
   PostgreSQL available for offline commands. Confirm real target/identity.
2. Provision independent random 32-byte active recovery key in a trusted 0700
   directory owned by the service account; 0600 regular single-link file.
   Record a separate protected recovery copy and verify it. Never print,
   overwrite, commit, or reuse signing/TLS/session secrets. Initial deployment
   uses only one active key; retained-key rotation is not a production-tested
   procedure, and must not be improvised.
3. With the exact candidate binary, protected migrator DSN, CHEZHI_MODE=server,
   CHEZHI_CARD_RECOVERY=production and CHEZHI_CARD_RECOVERY_ACTIVE_FILE set to
   the absolute active file, use:
   - db-card-recovery-status chezhi chezhi_runtime (expect V11_UNMIGRATED)
   - db-card-recovery-migrate chezhi chezhi_runtime
   - db-card-recovery-status chezhi chezhi_runtime (expect V12_REGISTERED)
   Check db-check --migrator and --runtime with respective protected DSNs.
   If interrupted, keep all writers stopped, rerun status; HOLD on any
   inconsistent state. Before commit V11 can be retained after verification;
   after commit never downgrade or replace with stale backup, use forward repair.
4. The reviewed staging launcher uses the private root's card-recovery-keys/active
   and explicit card-recovery-enabled marker (exact production newline,
   owner 0600). Optional retained-<32 lowercase hex> files are validated; do
   not add them during initial migration. Marker alone cannot bypass Go schema,
   key or grant checks. Atomically install only the reviewed paired server,
   admin gateway, launch/backup scripts and matching checksum manifests while
   stopped. Do not rerun init/install into the existing tree. If actual phone
   startup differs, preserve verified existing functionality and adapt the
   exact new configuration, then independently check scripts and boot path.
5. Before admitting new business writes, take a paired ordinary dump (exclude
   chezhi_card_recovery.sealed TABLE DATA; retain expected IDs), and encrypted
   db-card-recovery-export <database> <new absolute file> under the same stopped
   writer boundary. Verify native TOC, full decode, independently recorded
   SHA256 digests, and protected off-device custody for backup pair and keys.
   Restore into an isolated new database; recover deployment identity and
   reapply reviewed grants before db-card-recovery-restore <database>
   <absolute archive> <trusted sha256>. Never overwrite a nonempty vault.
   Validate status, expected-vs-sealed equality, business and authorization.
   Periodic ordinary backups alone do not provide full-card recovery. A repeatable
   paired backup schedule remains an operational acceptance gate; do not claim
   that V12 ordinary backups can recover full cards by themselves.
6. Start only the matched V12 origin and admin gateway. Verify TLS, loopback
   binds, Access and admin authentication, readiness, old client compatibility,
   online/offline license validation, issue and reveal/copy/audit, forbidden
   routes, historical digest-only cards, pagination, long remarks, health
   and boot recovery. Use authorized test cards, redact plaintext, revoke as
   appropriate. Confirm backup/restore and rollback dispositions.
7. Report actual evidence with commit, artifact digests and results. No
   production PASS from CI alone. No new paid service or network disruption
   outside approval. Keep the exact rollback/forward-recovery evidence.

## Explicit HOLD conditions

Unknown live state or identities, missing verified backups/keys, wrong schema,
permission mismatch, unsupported installed launch configuration, failed paired
restore, missing ciphertext, no maintenance approval, or any unauthorized
external exposure. Do not auto-retry, drop V12, or launch V11 on V12.

## M14 candidate integration

For current PR #34 candidate and exact M14 gates, see M14-DEVICE-HANDOFF.md. Freeze the eventual approved HEAD and merged main CI, not the older PR #31 reference alone. M14 engineering acceptance does not replace stopped V11-to-V12 maintenance approval, actual independent recovery and device acceptance. Do not activate the sampler, install candidate scripts or change live services until approved.
