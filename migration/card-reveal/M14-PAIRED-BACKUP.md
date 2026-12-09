# M14 — consistent paired backups, gated candidate

Production V12 remains HOLD. No production operation is authorized here.
Baseline: d51d76e5d2435af9ea5eca207ae0004862457921 (merged V5 UI).

## M14.1 — shared snapshot primitive

The existing ordinary dump excludes sealed TABLE DATA intentionally, and the
existing offline vault exporter uses an exclusive deployment lock. Neither
alone is a disaster recovery solution. Do not simply run them consecutively
while writes continue.

Candidate: acquire a dedicated shared deployment lease before starting a
read-only repeatable-read transaction. Validate database identity, V12 catalog,
migrator role, registered key policy and exact expected/ sealed inventory.
Export the MVCC snapshot and read/authenticate/seal the vault in that same
transaction. A synchronous native pg_dump imports the same snapshot, excluding
sealed TABLE DATA. Keep the transaction and deployment lease alive until dump
completion. The callback contract is internal; no executable or HTTP entry
point is added. A successful callback alone is not sufficient for publication.

Real PostgreSQL disaster test retains the original stopped path and adds an
online path that holds a live deployment lease and issues a new card between
snapshot creation and native dump import. Restored inventory must exclude the
post-snapshot card, while the live source retains it. Existing wrong-key,
missing-row, restore and post-restore authorization/reveal checks stay intact.
CI must pass on PG18 before progressing.

## Remaining mandatory gates

- Trusted native dump runner, bounded timeout, protected connection config,
  native TOC/full decode, exact pair manifest, independent authenticated digest,
  durable private atomic publication, no overwrite, interruption injection.
- Local automatic scheduling and verified retention; no deletion of last
  usable pair, no production service outage or ordinary export regression.
- Encrypted off-device copy, independently protected key custody, periodic
  disposable restore and stale/failed-backup monitoring.
- Owner read-only status in existing backup panel; no browser secret upload or
  destructive restore endpoint. Preserve the approved V5 visual baseline.
- Real Termux deployment compatibility, resource measurement, USB transfer
  and authorized maintenance. No paid service required.

No production activation, no new migration, no changed ordinary export or
existing stopped archive semantics. M14.1 remains candidate until CI passes.

M14.1 evidence: dfdb169 PR CI 13/13, real PG17.10 and PG18.7 online and offline disaster restore subtests PASS. M14.2 candidate adds a Linux/Android-only CLI publisher with exact loopback DSN and protected pgpass, no inherited PG overrides, bounded native dump, TOC and full decode checks, private staging, synced manifest and atomic no-replace directory publication. The manifest digest must be independently retained; local hashes alone do not authenticate an off-device backup. A partial directory is never a valid pair, and a post-rename fsync failure is HOLD. Caps: 512 MiB ordinary dump, existing 100k inventory and vault envelope limit, 1 GiB minimum free, 2-minute snapshot and 4-minute total context. No automatic deletion, scheduler, or production enablement. Test-only publication fault and TOC checks plus existing native disaster recovery tests; real native CLI invocation on Termux remains a gate. Trusted tool installation and parent-directory custody required.

## M14.3 candidate — daily dispatcher and preservation fence

M14.2 CI c10e0dd: 18/18 PASS. The existing runit backup loop now classifies the actual contiguous PostgreSQL schema before choosing the backup command. V11 retains the existing ordinary daily backup; V12 requires the exact production marker, protected recovery keys, reviewed binary checksum and local readiness, and executes the new daily paired command. No authorization-only fallback for V12, unknown schema or marker mismatch. The daily CLI uses a private nonblocking lock, UTC day selection, strict canonical manifest and digest checks for today's pair, future/duplicate-day detection, partial-directory HOLD, and no replacement. A successful message explicitly says restore_verified=false. After seven pairs request retention review, at 35 refuse new pairs rather than deleting data. The 1 GiB free floor still applies. These are temporary preservation limits; seven-day/four-week rotation and off-device receipts remain M14.4 gates. Do not claim local digest equality proves restoration or source authenticity. No automatic deletion of V12 pairs. The actual installed Termux runit tree must be verified before adopting the new dispatcher; no production change authorized.

## M14.4 candidate — offline authenticated transfer

The new POSIX/WSL `paired-transfer.py` exports the exact three-file pair as a single native age ciphertext using the independently verified public recipient; no plaintext intermediate archive, vault key, age identity, or network on the phone. Import requires independently trusted ciphertext AND pair manifest SHA-256, copies ciphertext into private storage before decryption, enforces fixed framing and file limits, rejects extra bytes, validates the ordinary native TOC/full decode, and publishes via no-replace atomic rename. Parent directories and native tools must be trusted. Linux/WSL receiver storage must be encrypted and private (not a permissive Windows-mounted filesystem); native Windows support is not claimed. Receiver output explicitly states restore_verified=false; decryption and native decode are not a database recovery receipt. No automatic deletion or remote synchronization is authorized. Real age and PostgreSQL 18 native transfer fixture added. Future safe rotation requires independently authenticated off-device durable custody and actual restore verification, not merely an imported file or a locally editable flag. Transfer identity and vault recovery keys are separately protected and never part of the pair.

### M14.4 — independent receipt and read-only retention policy

Transfer CI 4045031: 18/18 PASS, including real age, PG18 native archive decode, independent digest, wrong-key/tamper/overwrite/lock denial and exact receive. `paired-retention.py` is a read-only plan, not a deletion command. It locks the same daily root and verifies every pair, rejects ambiguous days/future clocks/partials, and uses a separately pinned Ed25519 public key (independent raw public-file SHA256). Receipt directory must be private, separate from the key directory and pair root; the private signing key must never be on the phone. Each receipt is exact JSON signed as raw bytes, with detached 64-byte signature, named <pair-id>.json and <pair-id>.sig. Schema chezhi.pair.restore-attestation.v1 binds pair id, database, manifest digest, encrypted off-device copy digest, evidence digest, verification UTC time, PG18, restore tool commit and the ordered complete check list in the code. The signed evidence is an attestation by the independent verifier, NOT an automatically established recovery fact. No production receipt issuer is included; M14.6 must implement/run the actual disposable recovery and independent custody checks before signing. Unverified or stale (>30 days) receipts preserve all corresponding pairs; malformed, wrong-key, mismatched or incomplete receipts HOLD the entire plan. Keep latest two pairs, all pairs from the most recent seven UTC calendar days, newest pair in each of four preceding rolling seven-day buckets, and newest fresh independently attested local pair. Only other fresh-attested pairs may be marked REVIEW_RETIREMENT; never authorize deletion in this plan. A real OpenSSL Ed25519 synthetic fixture tests tampering, wrong signer, stale/missing/incomplete receipt, retention windows, clock/partial/lock denial and unchanged source. Actual off-device restore, receipt issuer, guarded execution and physical transport remain gates. Do not import test receipts or test signing keys into production.

### M14.4 — exact restored archive verification and end-to-end evidence

Receipt planner CI cdee5c0: 18/18 PASS, including real Ed25519 retention fixture. New stopped-maintenance `db-card-recovery-verify-archive <database> <runtime-role> <absolute-archive> <trusted-sha256>` requires explicit mode and a protected database URL file, takes the existing exclusive deployment/row inventory locks, authenticates the selected encrypted archive, checks catalog/data, completeness, exact canonical archive payload equality and restricted runtime grants. It does not write business data or claim that mutable ordinary data, client authorization, independent key custody or durable off-device storage have been verified. The output explicitly says full_recovery_receipt=false. The regression checks missing vault, wrong key, authenticated different archive, tampered archive and live-deployment denial. PG18 additionally exercises real age export/receive of an actual consistent source pair and uses the received native dump and vault bytes for full disposable restoration, identity/grants, authorization and owner reveal checks. The fixture is not an actual production receipt or a production receipt signer. Do not use test attestations for retention. Operational restore runner, independent custody confirmation, signer, sync and guarded cleanup still remain necessary.

### M14.4 — operational isolated restore rehearsal

End-to-end CI 1f0d62f: 18/18 PASS with real PG18 restored authorization/reveal using exact independently received bytes. New receiver-side `paired-restore.py` creates a fresh PG18 native cluster using only a short private Unix socket. It takes no production DSN and rejects root, nonprivate paths, mismatched trusted manifest or binary hash, wrong mode, and incomplete inventory. Use Linux/WSL, trusted native PG18 tools and independently verified server executable and source tree on encrypted storage. It copies and hashes the pair, restores ordinary archive, compares COPY row multisets and sequence state before any intentional rebind changes, then recovers deployment identity, restores and verifies vault, reapplies/checks restricted grants, and stops and cleans only its own scratch cluster. No network listener, no signing, no deletion of source backup. Output is partial rehearsal evidence; off-device durable ciphertext and independent digest/key custody and actual authorization/reveal must still be verified before the independent operator can sign a full receipt. CI invokes the same tool against a real received pair inside a disposable network-disabled PG18 container, including wrong-digest denial. Bounds include 512 MiB plain SQL per comparison, 2 million rows, and minimum 3 GiB free scratch. These are conservative candidate defaults. This tool is not the production recovery procedure, nor does CI authorize a receipt for a real customer's backup.

Independent rehearsal fd874a5: 17/18 CI, PG18 rehearsal failed (opaque subprocess exit 1). Candidate compatibility hardening uses an explicit private-socket keyword DSN and replaces the fresh cluster HBA before startup (local trust only via private socket; TCP reject and no TCP listener). Redacted stage codes now distinguish initialization, ordinary restore/comparison, rebind, grants, vault and runtime checks without logging SQL, paths, secrets or cards. Exact cause remains unconfirmed until the new CI evidence; all original acceptance assertions remain enabled.

Rehearsal 4e4535e: 17/18 CI; redacted diagnostic now isolates the failure to ordinary_dump_comparison, after private socket startup and native restore. Static inspection found missing mandatory pg_restore output target (neither --dbname nor --file); existing M10 restore tool correctly uses -f. Candidate correction explicitly streams -f - into the bounded exclusive output descriptor and adds separate diagnostic stages for both native exports, both parsers, table inventory, row equality and sequence equality. No comparison was removed or relaxed. The specific runtime cause is not yet confirmed by a passing rerun. No new production action or receipt issuance is permitted.

### M14.4 — independent operator receipt publication

f857ea6: 18/18 PASS; actual isolated PG18 private socket rehearsal and complete received-pair disaster restore both logged PASS. New receiver-only paired-receipt.py validates a pinned, fresh (24h) partial rehearsal report and separate pinned explicit independent operator review of the exact pair/manifest/ciphertext/report digests. The operator must actually verify the four pending checks (durable independent ciphertext, independent digest custody, authorization/reveal, and independent key custody); the tool cannot prove human observations and does not infer them from CI. It re-authenticates/decrypts the current private ciphertext, fsyncs it and its parent, validates source identity, signs with the independent pinned Ed25519 verifier key using a protected descriptor, independently verifies the signature, and publishes the receipt plus exact evidence bundle atomically without overwrite. Copy only the pair-id.json and pair-id.sig to the phone's private receipt inbox after independent review; retain the three evidence files on the verifier. No signing key/age identity/recovery key exported. No automatic signer on phone, no deletion authorization. The issuer contract fixture uses real age and OpenSSL with synthetic rehearsal/review and a fake native decoder; the separate mandatory PG18 native transfer and actual received-pair rehearsal tests remain unchanged. No fixture receipt may be treated as a production attestation. Automated synchronization and guarded cleanup still require implementation and physical-device acceptance.

### M14.4 — idempotent receiver-side encrypted custody sync

New paired-sync.py processes a private queue of 1–35 exact pair IDs and independently authenticated manifest/ciphertext digests, with a separately trusted SHA256 of the queue. It consumes ciphertext already copied to a local transport directory; it does not drive ADB, open a network service, or assume the queue from the transport is trusted. The receiver lock excludes overlapping sync; missing transport is an explicit awaiting_transport state; new custody is staged, digest-checked, authenticated via age and native PG18 TOC/decode, then atomically published without overwrite. Existing custody is rechecked and re-authenticated, even when the original transport is absent. Invalid existing custody HOLDs instead of replacement. Only ciphertext and minimal custody metadata persist; temporary plaintext must be on protected encrypted storage. No restore receipt, deletion authorization, or source cleanup. Existing real age/PG18 fixture extended to exercise wrong queue/key, concurrent lock, retry, missing transport, corrupt custody, exact ciphertext, and preservation. Physical USB/ADB acquisition and scheduler integration remain M14.7 gates; repeated invocation is safe but no production scheduler is installed by this commit.
