# Owner-only key reveal: design, not a deployment

The internal/cardvault helper and PostgreSQL issuance adapter are exercised
by an isolated real-database fixture. The adapter is unset in normal operation:
isolated HTTPS startup and owner reveal are available, but production
configuration, formal migration registration and production backfill are absent. Existing one-way card digests cannot be
turned into full keys. The candidate schema is deliberately not in db-init.

The candidate writes sealed rows inside the existing order/card/audit
transaction, with no plaintext stored and no fallback if the adapter fails.
Its independent, nonzero recovery namespace must be stable through signing
scope rotation and recovery; never substitute the authorization signing scope.
The fixture tests successful issuance, decryption after recreating the vault,
historical digest-only cards, duplicate order rejection, a second-row failure,
and rollback after audit failure. No production enablement is authorized.

## Key lifecycle foundation

The immutable in-memory key ring selects exactly one active key for new
issuance and resolves old records by authenticated key ID. It rejects
duplicate, invalid and missing key IDs and supports at most 16 keys including
the active one. Rotation does not rewrite existing ciphertext. Inventory
coverage is a prerequisite, not proof of successful decryption. No key may
be retired while any live row or retained recovery backup depends on it.
File custody, registered policy, authenticated startup checks, offline
rotation authorization and backup inventory remain required before enabling
production. No automatic retirement or production activation is implemented.

## Protected key-file loading candidate

The isolated loader accepts absolute paths in a trusted, access-controlled
directory, exactly 32 raw bytes per independently generated key, and explicit
active/retained files. It rejects final-component symlinks/reparse points,
multiply linked files, wrong lengths, broad permissions and duplicate keys.
POSIX files must belong to the service account. Windows checks file ownership
and DACL through the existing owner-recovery policy. POSIX uses no-follow and
nonblocking open; Windows denies concurrent writers and opens reparse points
without following them. Parent-directory custody remains an operator
prerequisite. Errors do not include file paths or secret bytes. Buffers are
cleared after ring construction (not a guarantee of full process-memory
erasure). No production key generation command or activation is introduced in this candidate.

## Registered policy and reveal transaction candidate

The isolated schema now registers one stable recovery namespace and current
key ID, with a foreign key from sealed rows to that namespace. Each issue
and reveal checks the configured ring against database policy. The internal
single-card reveal operation requires the shared owner session, current
account revision, current owner credential revision and unexpired session;
it holds the existing shared account lock against logout and credential
changes and commits a metadata-only audit before returning
plaintext. Errors including missing historical rows, wrong policy, invalid
session and failed audit return no plaintext. Runtime activation, HTTP/CSRF,
privilege rehearsal, backup and authenticated startup checks remain pending.
The candidate grant script separates policy SELECT, sealed SELECT/INSERT,
and audit INSERT. It is not included in the normal grant script.
The policy is provisioned and rotated only inside the isolated fixture;
production offline maintenance commands are not implemented.

## Storage and issue path

- Design a new, narrowly scoped PostgreSQL schema with one append-only sealed
  record per new card. Reference the unchanged card ID. Store a 16-byte key ID,
  12-byte nonce and 45-byte ciphertext with a unique constraint on key ID and
  nonce. Keep the vault key outside PostgreSQL. Design a separate append-only
  owner-reveal audit with no payload. Grant only the specific reads and inserts
  and verify absence of extra write privileges and PUBLIC grants.
- Use a default-disabled, standalone HTTPS configuration. Read an independent
  cryptographically generated 32-byte AES key from an owner-protected secret
  file. Neither a signing key, TLS key nor session secret is suitable. Verify
  the configured file and registered deployment/key ID or authenticated canary
  with the schema before serving; do not silently fall back to digest-only
  issuance on configuration or encryption failures. Design rotation and key
  retirement explicitly before enabling production. Never log the file
  contents or include key material in the database.
- Seal before writing the issuance transaction. Insert the encrypted records
  after inserting their card rows, in the same transaction as cards, order
  and issue audit. Preserve commit-unknown handling and duplicate rejection.
  Exclude sealed records from normal card reads and accounting aggregates.

## Reveal and recovery

- Require an explicitly confirmed POST for one card on the existing protected
  admin route. Enforce owner role, admin gateway, admin session, CSRF and
  same-origin transport. Recheck the current database session/account inside
  the reveal transaction. Authenticate/decrypt and validate the current
  digest. Commit an append-only, metadata-only audit before responding.
- Use a dedicated no-store response only after successful commit. Keep keys
  out of ordinary lists, hidden DOM, URLs, browser persistence, telemetry,
  caches, exports and application backups. Show a truthful unavailable state
  for historical or restored authorization-only cards.
- Standard Termux logical backups and restore rehearsals currently dump all
  tables. Update every supported normal exporter and pg_dump path to exclude
  vault table data and verify archive manifests. Ordinary backup/restore
  preserves activation and audit but must not imply restored reveal support.
  Maintaining reveal through a disaster is a separate, opt-in vault backup
  decision with independent encryption key custody. Database/WAL operators
  may be able to copy ciphertext; they must never receive the vault key.

Before release: exercise the packaged isolated HTTPS owner flow through issue,
restart and reveal; prove wrong-key startup failure, commit rollback on vault
failure, non-owner denial, one reveal audit per successful response and no
plaintext in normal UI, export, archive or logs. Rehearse upgrade, scoped
runtime grants, restore and rotation against the supported PostgreSQL and
Termux versions. No production migration is authorized by this design.

## Isolated HTTP preview

The authenticated admin gateway now has an exact, POST-only card-reveal view
and per-card owner action. The preview requires HTTPS, an initialized internal
adapter, demo configuration and a matching test database. The explicit isolated startup configuration can initialize the adapter only
on a matching test database; production enablement remains unavailable. CSRF, same-origin, scalar fields,
current owner session and committed audit are mandatory. The response is
no-store with a dedicated copy button; the normal list includes no plaintext.
Page navigation clears displayed values as a best effort, not a guarantee of
browser memory or clipboard erasure. HTTP integration and PostgreSQL tests
cover default-off, wrong mode, anonymous, GET, foreign origin, duplicate field,
missing confirmation, historical records and failed audit. Production startup,
formal migration, runtime grants and backups remain unapproved.

## Isolated HTTPS startup and restricted runtime rehearsal

Set CHEZHI_CARD_RECOVERY=development and CHEZHI_CARD_RECOVERY_ACTIVE_FILE to
an absolute protected 32-byte key file in HTTPS test mode only. Optional
CHEZHI_CARD_RECOVERY_RETAINED_FILES uses the platform path-list separator.
The schema and policy must already be installed in an offline isolated
fixture, with candidate grants applied. Startup checks the deployment lease,
registered active key, every stored ciphertext and effective runtime grants,
including PUBLIC and column-level rights. Incorrect or omitted configuration
prevents startup; issuance with no vault refuses to proceed if the recovery
schema exists. Runtime readiness checks the registered active policy.
Old binaries predate these checks and must never be started against this
schema. This is not a production upgrade or rollback procedure. Candidate
schema installation, rotation and grants are still rehearsal-only; normal
backup exclusions, formal catalog/migration integration and restore policy
must be finished before production can be enabled.

## Ordinary backup isolation (candidate)

The Termux managed daily and manual logical dump commands explicitly exclude
TABLE DATA for chezhi_card_recovery.sealed. The ordinary dump verifier and
age export/receive paths independently reject that TOC entry, even when the
archive checksum and age authentication are valid. Existing incompatible
archives are preserved, not silently deleted or rewritten. The PG18/age
fixture creates an opaque synthetic sealed row, checks the exclusion, rejects
full archives through ordinary export/receive, and verifies the restored
ordinary archive has an empty sealed table with normal fixture rows intact.
The original source row remains untouched. The checks apply to archives
created by the supported dump tools, not arbitrary hostile SQL archives.
Schema, recovery policy and metadata-only reveal audit can remain in ordinary
backups; they do not contain AES secret keys or recoverable ciphertext.
Ordinary recovery is authorization-only; the dedicated restore/enablement
procedure for a missing vault, separate encrypted recovery archive and
independent key custody is still pending. Production startup remains fenced.

## Independent encrypted archive candidate

The isolated offline commands db-card-recovery-export <database> <new-absolute-archive>
and db-card-recovery-restore <database> <absolute-archive> <trusted-sha256>
require CHEZHI_MODE=test, CHEZHI_CARD_RECOVERY=development, the existing
protected active/retained key files and the migrator database connection.
All server instances must be stopped. The explicit database name, matching
test identity, exclusive deployment lock and migrator role are checked.
The archive has a versioned AES-GCM envelope using a domain-separated key
derived from the active vault key; retained keys can read old archives.
It includes sealed records and a digest/count of all card identities, not
raw cards or secret key files. The whole envelope is authenticated before
any restore transaction; each individual row is then authenticated again.
The independently preserved SHA-256 printed on successful export is required
for restore. The ordinary backup must have the identical card inventory and
namespace; an empty sealed table is mandatory. Restore is all-or-nothing and
does not change activation state, orders, owner credentials or signing keys.
The isolated implementation caps inventory at 100,000 cards and archive
payload at 32 MiB; no production capacity or runtime bound is claimed.
Archive creation is exclusive, private and synced; a failed/interrupted
write may leave an incomplete file, which must not be treated as a backup.
Keep archives and all required key files separately under trusted custody.
Never use a stale archive to replace newer records. Exact inventory matching
is not a freshness proof for two archives with the same card identities;
select the independently recorded archive digest. The fixture exercises
wrong database, live lease, wrong key, tampering, inventory mismatch,
nonempty destination and injected second-row rollback. A separately restored
ordinary database and production upgrade/restore rehearsal remain required.

## Approved admin UI integration

The branch incorporates the merged admin UI and pagination without replacing
unrelated files. The owner-only reveal action lives in the per-card more-actions
menu, including revoked cards for historical lookup. The normal list contains
no raw card. A same-origin POST requests the JSON presentation only when the
isolated owner card page has the feature enabled; the original HTML response
is the no-JavaScript fallback. Both go through the identical transaction and
committed reveal audit before returning a value. No production enablement or
edge route change is included. The modal clears its display on close, escape,
and page navigation, and invalidates pending replies; clipboard contents
remain under the operating system/user's control. Browser checks use only a
synthetic value, and the PostgreSQL test separately verifies actual audited
JSON retrieval and rejection. Production migration and restore still pending.

## Explicit registered V12 migration (isolated only)

The new `db-card-recovery-migrate <database-name> <runtime-role>` command
requires test/development mode and an existing protected active key file.
It registers version 12, candidate DDL, random namespace, policy and scoped
grants in one offline transaction. The migrator must be able to SET ROLE to
the existing restricted runtime; effective grants are checked before commit.
Ordinary db-init still creates V11 and refuses to modify registered V12.
No production mode or production upgrade path is enabled. Existing V11
candidate fixture setup remains available for isolated regression tests.

## Production-mode candidate (not deployment authorization)

The exact server/production pair is now supported by explicit migration,
startup and archive commands. Development/test remains separate. The server
requires registered V12, HTTPS, the matching deployment lease, authenticated
rows and restricted grants. The private admin gateway admits only the exact
POST /?view=card-reveal route; origin owner, CSRF and audit checks remain.
Ordinary db-init remains V11-only. Mode changes on a recovery database are
refused. Production rollout and rollback rehearsal remain required.

## Upgrade and rollback fence

M10's legacy program-only upgrade, rollback and restore-test must hold on V12 or any unregistered recovery schema. It does not coordinate vault archives with native business backups. Its ordinary dump excludes sealed table data and rejects recovery-schema archive TOCs. Do not bypass the existing candidate schema check. Before migration, a verified V11 binary/config pair can be retained; after V12 commits, use forward recovery, not automatic schema downgrade or stale snapshot replacement. A separate reviewed stopped-maintenance and paired backup procedure is required before actual deployment.

## Interrupted migration classification

Keep all origin instances and cooperating supervisors stopped. Run the exact
candidate binary's `db-card-recovery-status <database-name> <runtime-role>`
with the same explicit mode and protected key files. It obtains an exclusive
deployment lock and reads committed migration history, catalog, deployment
identity, data, policy, available ciphertext authentication and role grants
without changing rows. `V11_UNMIGRATED` means no V12 registration or schema;
`V12_REGISTERED` means the checked V12 structures and keys match. Any other
result is HOLD. Neither success marker authorizes restart or rollback, nor
proves a restored archive contains every expected sealed row. A commit-unknown
migration error explicitly directs the operator to this classification instead
of retrying DDL. After V12 registration use forward recovery; never drop V12
or restore a stale backup automatically. Final paired backup and actual
stopped-maintenance rehearsal remain mandatory.

## Independent completeness inventory (pre-release V12 schema)

New sealed issuance atomically inserts its card ID in the append-only
`chezhi_card_recovery.expected` table. Ordinary backups retain these IDs but
exclude sealed records. Startup, offline export and maintenance require exact
set equality; restore requires the expected row count and verifies exact
set equality before commit. Digest-only historical cards are not inserted.
This catches missing or substituted sealed records against a trusted ordinary
backup; it is not protection against tampering with both backups. V12 remains
unreleased; recreate earlier isolated V12 fixtures rather than silently adopt
an older candidate schema. Keep verified paired backup digests and recovery
keys independently protected.
