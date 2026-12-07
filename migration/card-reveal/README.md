# Owner-only key reveal: design, not a deployment

The internal/cardvault helper and PostgreSQL issuance adapter are exercised
by an isolated real-database fixture. The adapter is unset in normal operation:
no startup configuration, migration registration, runtime grants, HTTP reveal
route or production backfill exists. Existing one-way card digests cannot be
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
erasure). No key generation command, environment setting, startup activation,
or database policy binding is introduced in this candidate.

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
adapter, demo configuration and a matching test database. The normal startup
path still cannot initialize the adapter. CSRF, same-origin, scalar fields,
current owner session and committed audit are mandatory. The response is
no-store with a dedicated copy button; the normal list includes no plaintext.
Page navigation clears displayed values as a best effort, not a guarantee of
browser memory or clipboard erasure. HTTP integration and PostgreSQL tests
cover default-off, wrong mode, anonymous, GET, foreign origin, duplicate field,
missing confirmation, historical records and failed audit. Production startup,
formal migration, runtime grants and backups remain unapproved.
