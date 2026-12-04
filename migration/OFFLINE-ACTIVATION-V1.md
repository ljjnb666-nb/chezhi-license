# M12.2 Offline activation — draft, not enabled

The first release should support manual file transfer instead of requiring
the PC to have another internet connection. This work is independent of the
Termux cold-start repair. No production route, DB migration, SDK export or
desktop admission change is enabled by these protocol primitives.

## Protocol v1

The existing online V2 protocol remains unchanged (five-minute online
credential). Offline bootstrap is a different signed purpose, not an
online success and not a general offline license.

The device generates a P-256 signed request with a random nonce, independently
configured deployment/product and request timestamp. No card, password or
private key is included. The request is valid for at most 24 hours against
issuer time. Its binary wire format is the domain
`CHEZHI/OFFLINE-REQUEST/V1\0`, deployment digest (32 bytes), product byte
length and ASCII product, SEC1 public point (65 bytes), nonce (32 bytes),
issued UTC seconds (8 bytes, big-endian), P1363 low-S signature (64 bytes).
The signature is over SHA-256 of the transcript preceding it.

The operator will import the request in the authenticated owner workflow
and select the corresponding purchased card. The authoritative database must
validate card eligibility and device proof, enforce a single-use request
nonce transactionally, bind only to the approved device, and audit the
issuance. Commit uncertainty must not return a provisional success.
A retry policy must preserve the original binding and activation timestamp.
The signing key is the existing independently provisioned licensing key;
the domain is distinct from online credentials and release signing.

The grant is the domain `CHEZHI/OFFLINE-BOOTSTRAP/V1\0`, same scope,
license ID (12 bytes), device fingerprint, signing key ID and request
nonce (32 bytes each), revision, issued time, grant expiry and actual card
expiry (8 bytes each, big-endian), Ed25519 signature (64 bytes). Lifetime
at most seven days and never beyond finite card expiry. The signed purpose
is bootstrap only. A perpetual card is not a perpetual grant.

The client must keep its pending nonce before export, require a match on
import, verify trusted scope and public key, match its device fingerprint,
and prove fresh possession of its existing device private key. Subsequent
loads require the stored license identity, nonce and revision checkpoint.
Zero expected license ID is allowed only during the first explicit import,
never during replacement or subsequent loading.

## Integration still required

- Owner-only issuance transaction, nonce persistence and bounded cleanup;
  CSRF, reauthentication, audit and conflict behavior. Never offer an API
  that signs caller-provided grant claims directly.
- Separate transport for authorized online refresh. Preserve exact V2
  response parsing and old-client compatibility; do not silently add
  fields to the existing exact-object response.
- Native ABI extension, reviewed bounded buffers, CNG callback and DPAPI
  storage. No authorization from a saved raw card or public key alone.
- Desktop state machine: signed bootstrap permits only a time-bounded,
  authorized connection attempt; once network becomes available, immediately
  revalidate. Explicit denial or signature failure invalidates bootstrap;
  transient outage does not refresh or extend it. Cleanup and official
  client restoration must remain available.
- Persisted denial/expiry/revision and clock checkpoints, crash and
  multi-process behavior. DPAPI does not protect against restoring an
  entire old user profile; local-admin rollback cannot be fully prevented
  without a trusted external clock/state. Document residual risk.
- An offline import does not supply a raw card. The desktop and service
  must define a secure post-connect revalidation credential or explicitly
  ask the user for the purchased card locally before connecting, protected
  by the existing store; never put card secrets in the request file.
- Test actual Windows offline startup, restart, authorized network
  connection, immediate revalidation, denial, expiry, outage, rollback,
  device copying, credential replacement and upgrade.

Do not deploy or publish until integrated dual-repository CI, independent
review and actual authorized device/network tests pass. QR self-service is
out of scope for the initial manual file release. Zero new paid services.

## Isolated owner UI implementation

The current draft adds a dedicated owner-only page at the exact query
`/?view=offline-activation`. It is deliberately disabled unless the
service is secure, the signing policy is configured, the environment is
explicitly set to `CHEZHI_OFFLINE_ACTIVATION=development`, and the database
identity matches a test-mode deployment. It is not allowlisted in the
production management gateway and is not linked in the production menu.

The isolated test installs `migration/offline-activation/ledger.sql`
only into its disposable database. The operator enters a selected card ID
and lowercase hex of the signed binary device request, not the raw card
secret. The preview displays the order, card state, epoch and full device
fingerprint without activating the card. A five-minute server-authenticated
ticket binds the preview to the owner session, exact card ID, epoch and
request digest. The subsequent POST requires the current owner password,
CSRF, exact Origin, confirmation and the existing shared reauthentication
rate budget. The download is a binary `.czlicense` attachment, no-store,
returned only after successful transaction commit. A lost response is not
a license rebind: reconcile the immutable issuance record and use a new
signed request for the same device and card if appropriate.

Remaining production gates include a reviewed schema migration, ledger
privileges/retention and restore validation, production management route
allowlisting and navigation, and compatible Windows ABI/client integration.
Do not set the development flag on the live phone. The current UI is
an isolated vertical slice, not a release-ready business workflow.

## Windows native ABI increment

The existing `ChezhiLicenseABIVersion=1` and online exports are unchanged.
An additive `ChezhiLicenseOfflineABIVersion=1` advertises the two new
exports. For fixed product `chezhi`:

* `ChezhiLicenseCreateOfflineRequest`: receives the 32-byte deployment
  digest, 65-byte device public point, and synchronous CNG signing callback;
  returns exactly 266 bytes (32-byte pending nonce plus 234-byte request).
* `ChezhiLicenseCheckOfflineGrant`: receives the fixed trusted deployment,
  32-byte public signing key, exactly 271-byte signed grant, 12-byte expected
  license ID, 32-byte pending nonce, minimum revision and device callback;
  returns exactly 44 bytes (12-byte license ID plus existing 32-byte
  big-endian metadata format). Zero license ID and revision are accepted
  together only for explicit first import. Stored grants require both.

The ABI retains no caller pointers. Valid-sized outputs are zeroed before
processing and on recovered panic; input buffers must be valid and must
not overlap output. Native callback memory is C-owned and cleared on exit.
The existing online DLL hash verification, restricted load path and ABI
remain in force. The managed bridge resolves offline exports only when
requested, so existing online-only clients are not forced to use them.

The Windows CI step creates a disposable per-user CNG key, generates a
real device-signed request via the DLL, checks and signs it in a Go
test-only process using a fresh fixture Ed25519 key, and reopens the
same CNG identity in a separate managed process for import. It checks
tampering, nonce, minimum revision, foreign device and trust roots;
cleanup is limited to the fixture slot and fingerprint. No production
signing secret is used. A negative ABI test checks output clearing.

This step is not a desktop admission change or DPAPI storage implementation.
The campus client still pins the old SDK, and the revised DLL and vendored
bridge must be promoted together only after Windows CI verification.
The Windows import UI, durable checkpoints, refresh transport, and
authorized network revalidation remain release gates.

## Same-license revalidation bridge

The additive export `ChezhiLicenseCheckOfflineGrantForRevalidation` uses
the existing grant-check argument order followed by a fixed 32-byte V2 card
hash. The output remains exactly 44 bytes, and the existing exports and ABI
versions are unchanged. The managed bridge requires a nonzero stored
revision and an exact-sized nonzero hash. The native SDK verifies the
stored license ID against the first 12 bytes of the hash and then checks
the signed grant, scope, nonce, revision, lifetime and device possession.
This is a local identity correlation, not an online authorization. Existing
V2 must still authenticate the full card hash and fresh device proof and
check authoritative revocation and expiry. Treat the hash as sensitive;
never put it in offline request files or logs.

The Windows fixture tests matching and mismatching IDs, malformed hash
length, missing checkpoints and revision rollback. Older SDKs do not
expose this optional symbol. A client that needs card correlation must
require the symbol. Both offline grant checks return status 8 for a
verified expired grant and 9 when the verified issue time is in the
future. A failed signature, binding or trust check retains status 5.
The online exports retain their existing status values and neither
offline time status returns claims.

The client CI invokes `TestPostgresWindowsDesktopOfflineLifecycle` using
an isolated PostgreSQL database, a loopback HTTPS V2 handler and the
compiled desktop fixture. It runs the desktop request, import and
admission, online recheck, unbind, persistent denial and higher-revision
reissue through the same card and device across separate Windows
processes. The test uses the real issuance transaction and ledger.
Production signing and Termux deployment still require their release
gates.

## M12.3 staged runtime privilege rehearsal

The offline ledger has a separate candidate runtime grant script at
`migration/offline-activation/runtime_grants.sql`. It is intended for the
schema owner in a disposable rehearsal after applying `ledger.sql`.
It requires a restricted `chezhi_runtime` login, distinct from the
schema/table owner, rejects inherited or direct mutation and grant-option
privileges, and grants only schema USAGE and table SELECT/INSERT in a
transaction. Existing excessive privileges cause refusal, not silent repair.
The PostgreSQL acceptance suite installs these scripts in a dedicated test
database, checks repeat application, positive read/insert privileges,
negative UPDATE/DELETE/TRUNCATE/schema CREATE operations and refusal after
an excessive column-level UPDATE grant.

This is a staged migration prerequisite, not production enablement.
The main schema history remains v9. Before promoting a formal migration,
update the versioned catalog and role checks, deployment and backup
contracts, and exercise migration from a v9 backup and recovery of a
populated issuance ledger with nonce reconciliation. Old binaries require
their exact schema version, so schema changes need an explicit maintenance
and forward-recovery plan. Do not set the development flag on a live
database or apply these candidate scripts there.

### Populated ledger recovery rehearsal

The isolated PostgreSQL acceptance script now issues a fixture card via the
restricted runtime and inserts one FK-linked ledger row with synthetic
digests. Native pg_dump/pg_restore into a separate database must preserve
the ledger, cards and orders exactly. Reapply grants after restore, verify
that the original nonce cannot insert a second row (including the actual
ON CONFLICT DO NOTHING pattern), and reject runtime deletion. This tests
database durability and uniqueness, not cryptographic validity of the
synthetic row; real signed issuance has separate lifecycle coverage.
The stricter privilege script also rejects PUBLIC ACLs, role memberships,
database CREATE and PostgreSQL 17/18 MAINTAIN privileges.

The current versioned schema and normal backup contract remain v9.
These isolated scripts do not yet implement the formal v10 migration,
full catalog validation, production signing or post-restore deployment
identity reconciliation. Do not apply to the live phone.

## M12.3 V10 migration candidate

The V10 candidate supersedes the staged V9 instructions above.
`db-init` now embeds the ledger SQL as its tenth ordered migration,
under the existing exclusive deployment lock and transaction. An unknown
pre-existing ledger namespace fails closed rather than silently adopting
or dropping its objects. The versioned catalog includes ledger columns,
constraints and primary index; migrator and runtime checks cover ledger
ownership and effective privileges. The normal grants script includes
only schema USAGE and table SELECT/INSERT for the ledger.

The new V9 upgrade fixture populates existing cards, injects a conflicting
namespace, requires rollback without changing schema history or business
records, then removes only the fixture namespace and tests repeated
initialization, data preservation and catalog drift detection. The
separate recovery fixture continues to test native dump/restore and
nonce uniqueness. Existing offline integration fixtures use the actual
migration rather than creating a duplicate ledger.

These changes are release candidates awaiting CI. They do not enable the
production issuance HTTP route. A V9 binary refuses V10, and a V10 binary
refuses V9. Production maintenance requires a verified pre-migration
backup and isolated restore, a reviewed V10 artifact and runtime grants,
stopping every writer, and approval before migration. If business writes
occur after migration, restoring the earlier V9 snapshot without
reconciliation would lose data; prefer forward recovery. Do not execute
these changes on the phone until the integrated release is accepted.

## M12.3 production issuance candidate

The startup-only `CHEZHI_OFFLINE_ACTIVATION` setting defaults to empty
(disabled). `development` is valid only in HTTPS test mode;
`production` is valid only in HTTPS server mode. Unknown settings or
mismatched modes fail configuration. Enabled startup requires a configured
signer, a matching V10 catalog and the existing restricted runtime preflight.
Production requests require an active server deployment lease, a matched
database identity and restricted runtime grants; the existing issuance
transaction fences deployment, account revision, owner password and card
epoch. PUBLIC ledger ACLs are rejected in the runtime preflight. The owner
navigation advertises the route only when the mode and signer are available.
The management gateway admits only the exact route, retaining verified
Access assertion, HTTPS, Origin and form restrictions. The origin retains
owner session, CSRF, password reauthentication, rate and replay checks.

The PostgreSQL fixture now exercises the production-mode path in a disposable
database using a separate restricted login and actual deployment lease,
including rejection of PUBLIC grants and mismatched modes, signed download
and nonce replay. These are candidate checks, not evidence of live
production operation. Keep the production setting unset on the phone
until a reviewed merged artifact, migration/recovery rehearsal, ingress
isolation and explicit maintenance approval are available.

### Operator file selection

The owner can find a card by prefix or order number in card management and select its offline issuance shortcut. The fragment is only a browser hint; the existing preview independently verifies the card, request signature, scope, expiry and device. The browser reads one exported .czrequest (V1: 468 lowercase hex characters), fills the existing scalar request field and sends the same form only on explicit preview. Manual paste remains available without JavaScript. No multipart upload, extra public route, request persistence, or change to the issuance transaction. An accepted file format is not a verified device signature.
