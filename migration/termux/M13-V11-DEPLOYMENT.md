# M13 — V11 deployment readiness and operator acceptance

Status: ENGINEERING_INTEGRATED / PRODUCTION_HOLD (2026-12-04). This is a maintenance plan and evidence index, not authorization to execute it. No real device has been inspected in this round.

## Frozen baseline

| Component | Commit | Evidence |
| --- | --- | --- |
| Server main | e8fecd4cf3b12228a81e6269ae45301590711f4b | [main CI 13/13](https://github.com/ljjnb666-nb/chezhi-license/actions/runs/47301172195) |
| Client main | 97d02f7b7e23e242f7ba737390ea8f69976bd0d1 | [main CI 5/5](https://github.com/ljjnb666-nb/campus-network-auth/actions/runs/47302244487) |
| Client SDK pin | 0ddc002026dc411f44924fa60a410fdfb2059240 | Exact second parent of server merge; five shared managed files matched at PR review |

Both merges retained the audited source tree and commit ancestry. Prior PR CI 21/21 and 8/8 passed. Hosted Windows CNG/DPAPI/TLS, PostgreSQL lifecycle, negative receipt and lease fixtures do not establish live campus or phone behavior.

## Candidate evidence inventory

GitHub API metadata from server main run 47301172195, not independently downloaded or signature-verified files. Outer SHA256 values are not binary hashes or release signatures. Fetch exact IDs only; expired, unexpected, missing or mismatched objects are HOLD.

| Artifact | ID | Outer SHA256 |
| --- | --- | --- |
| termux-android-arm64-unsigned-staging | 15823478907 | 89156dc329ae9b1e2f0014cfaf48b3892853b07db20e994c9b868293513c87bb |
| local-license-gateway-android-arm64-unsigned | 15823758013 | 4832e66b469421101313966a82a5c66a586a50d5d16b6732f88447e0f23d7e4a |
| admin-ui-acceptance-e8fecd4cf3b12228a81e6269ae45301590711f4b | 15824244402 | 2621d7a3ba056b49e75b073b2d421ea2ed033a2eba81c5df2fa6f8e0df3b5597 |
| postgres-acceptance | 15825196068 | 2e92fbff1917f1c209921f4d7697e53b8957018392132f9dd3bebf594658ec00 |
| postgres18-compatibility-evidence | 15824491934 | 8d5be710e4ec033041f80fe061bf868ef3d008a7c3b6fc437288b6f69778c78f |

Unsigned CI objects are NOT stable M10 release bundles. Existing release trust anchor, stable sequence, exact manifest and independently controlled signing key requirements remain unchanged. Do not manufacture a signature from a fixture key or publish a production release on this evidence.

## Ordered maintenance gates

1. **READ_ONLY_BASELINE:** authorized local/USB operator runs existing controller status and M10 detect/status, maintenance preflight, trusted HTTPS readiness, disk and PG major/schema checks. Confirm current binary/digest, exact deployment binding, public key fingerprint, boot entrypoints, connectors and live gateway versions. Record only redacted evidence. Installed schema is unknown until checked. Do not rerun init.
2. **ARTIFACT_VERIFIED:** independently download exact artifacts, verify outer SHA256, archive CRC, safe exact paths/manifest, source-commit and inner digests, ARM64 ELF, and independently provisioned release trust. Identify gateway route compatibility: old V2 gateway may reject new paths; do not assume M10's preserved gateway supports them. Freeze old origin AND gateway paired binaries/config/boot entries. 
3. **RECOVERY_VERIFIED:** obtain protected native PG backup, separately encrypted off-device recovery copy, old binary/digest and original private trust/config. Restore to isolated private PG18 (no production ports, no outbound/public access) and verify pre-migration catalog, row reconciliation including existing issuance records, and restore procedure. Never reuse production credentials in test logs. If restored cluster requires security rebinding, apply only the documented isolated recovery process, not production.
4. **MIGRATION_REHEARSED:** on isolated copy of the actual installed schema, run the reviewed candidate db-init with dedicated migrator, reapply migration/postgres_runtime_grants.sql as schema owner per SERVER.md, db-check --migrator and db-check --runtime using respective DSN files. Confirm V11 catalog, preserved business/issuance history, roles, signing policy and intended scope changes only in recovery clone. Check ordinary legacy calls and negative/positive leases in isolated HTTPS. Record exact old-version behavior against V11; do not assume backward compatibility. Unknown schema or drift is HOLD. 
5. **MAINTENANCE_APPROVED:** independent authorization for stopped production schema migration and gateway swap, with explicit outage window, verified restore and forward-recovery plan. The M10 upgrade/rollback path checks same-schema compatibility and cannot execute this migration. Do not disable that guard. Quiesce all writers and cooperating supervisors; confirm their identities and locks, pause boot as documented, take final verified backup. Keep database identity and keys. Run reviewed migrations only under the dedicated role and stopped-deployment protocol. Do not execute raw candidate SQL in lieu of db-init.
6. **NEW_BASELINE_DISABLED:** verify V11 and runtime privileges before starting the new paired origin and gateway, initially leave CHEZHI_AUTOMATIC_LEASE and CHEZHI_SIGNED_DECISION unset. Confirm original TLS/identity, login, normal authorized activation/validation/renewal, admin access, public isolation, backup/health/boot and ordinary older client behavior. Use dedicated authorized synthetic cards and revoke/clean test data per existing audit policy. 
7. **FEATURE_ENABLEMENT:** separate explicit approval; verified new gateway, service, catalog and production flags. Enable automatic leases first and test with authorized client, then signed decision and combined path after both switches and client build opt-in verified. No silent downgrade. Confirm paid expiry cap, 7-day max lease, durable issuance budget, precise denial, no grant on rejection. When not enabled, retain earlier client behavior. Do not use a cached expired/revoked grant to authorize protected operation.
8. **UI / DEVICE_ACCEPTANCE:** verify production management UI on authorized desktop/mobile, role visibility, no test wording on normal production screens, card/lease history, explicit preview/confirm, errors, overflow, responsive layout and redacted evidence. Hosted synthetic screenshots alone are not production UI evidence. Verify actual Windows first-launch modal, saved-card re-open, offline valid lease, network recovery, precise expiry/revocation and connection cleanup/official access recovery only within authorized network policy. Verify signed installer/update/rollback separately; do not treat unsigned candidate as commercial release.

## Rollback / interruption

Before schema changes: restore only the verified old program/digest/config pair using the existing controlled stop/lock procedure. After V11 changes: default to forward recovery; do not launch an incompatible old binary, downgrade schema, edit stored migration hashes, or replace production with a stale snapshot. If no new writes occurred and an approved recovery plan explicitly permits it, recover from the final verified backup under the documented identity procedure. Once writes occurred, reconcile them before any approved data recovery. Unknown process, lock, catalog, certificate, trust or binary identity is HOLD, not permission to overwrite or kill arbitrary processes. Preserve failed evidence and private recovery copies. No release or production completion until actual gates are signed off.

## Current disposition

| Gate | Status |
| --- | --- |
| Main integration | PASS (18/18 jobs) |
| Candidate metadata freeze | PASS (metadata only) |
| Actual archive/inner binary verification | NOT_RUN |
| Phone baseline / actual schema | UNKNOWN |
| Production backup and isolated migration rehearsal | NOT_RUN |
| Signed release and maintenance authorization | HOLD |
| Production migration, feature enablement, UI and campus acceptance | NOT_RUN |

Prior approved 100k-card device performance deferral applies only to capacity expansion, not data integrity or migration gates. No 24/72-hour waiting is introduced as a substitute for readiness. Real device access and separate approval/evidence are still required.
