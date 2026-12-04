# M12.4 Automatic offline lease candidate

Status: cryptographic foundation only; no public route or deployment enablement.
Baseline: service 0b9d71a; desktop PR #7. The existing V2 online credential lasts
at most five minutes; V1 offline grants at most seven days and never beyond the
card expiry. V10 issuance actor is constrained to admin. Do not bypass that
constraint, misattribute automatic issuance, or alter an installed migration.

## Target contract

- Online activation/validation/renewal remains unchanged for older clients.
- New clients explicitly request a device-bound automatic lease after a valid
  online decision. Proposed TTL 7 days, capped by the paid expiry. Perpetual
  cards still get bounded leases. The seven-day window bounds offline revocation
  exposure and is a proposed product default, not unlimited offline admission.
- Do not accept a raw saved card or an expired/revoked lease as authority to
  launch a protected operation. Campus operator authentication is independent.
- A reachable service's authoritative denial stops new admission immediately.
  Preserve safe cleanup, official client restoration and exit. Do not
  misclassify TLS failure, HTTP 530, timeout, or a five-minute proof deadline
  as paid card expiry.
- Automatic lease construction reuses the existing signed grant wire and a
  fresh signed offline request whose nonce is different from the online
  challenge. The Windows pending-request checkpoint must be persisted before
  dispatch; do not erase a still-valid active grant merely to request renewal.
- For exact expiry/revocation/device mismatch wording, add an authenticated
  versioned decision envelope bound to the outstanding request, scope, card,
  device and revision. Keep generic denial for missing card/unproven device,
  never trust arbitrary proxy error text. Older ABI and V2 JSON stay intact.

## Remaining implementation gates

1. Explicit versioned request/response and gateway allowlist; do not widen
   existing routes or weaken strict JSON/size/rate policies.
2. V11 reviewed migration or separate durable automatic issuance ledger with
   a truthful actor and unique nonces, restricted runtime role, catalog
   validation, backup/restore comparison and V10 to V11 recovery rehearsal.
3. In the existing consumeProofChallenge transaction lock the card, verify
   device proof and request, derive the post-mutation epoch, sign both outputs,
   insert the automatic issuance ledger row, and return neither on failed
   or ambiguous commit. Never authorize via a prior cached positive decision.
4. SDK optional new ABI entry point and managed client counterpart. Verify
   online signature, offline signature, expected full card hash correlation,
   request nonce, scope, device and revision. Atomically promote the verified
   lease with rollback/denial checkpoints. Older clients keep working.
5. Renewal/backoff and cold startup tests on Windows, PostgreSQL 17/18,
   negative/replay/concurrency/expiry/clock rollback tests, revalidation
   after network availability, real authorized campus tests and production
   deployment only after explicit approval.

The new helper buildAutomaticOfflineLease is intentionally not connected to
any HTTP route. Its unit tests cover bounded expiry, perpetual cards,
different device, scope, altered decision/request, expired request/decision
and signer mismatch. Passing tests do not establish atomic issuance, replay
protection, end-to-end renewal, or readiness to release.

## Transaction candidate (isolated test only)

The internal authorizeProofAndAutomaticLease entry now consumes the online challenge, binds/validates the card, checks the current signing policy, builds the bounded lease, and records both manual and automatic nonces in the SAME ledger and transaction. A ledger collision or failed insert rolls back the challenge and card mutation; a failed/uncertain commit returns neither output. The candidate SQL changes only the actor CHECK, preserves existing rows and the shared primary key, and is used by the isolated PostgreSQL test. It is NOT registered in postgresMigrations and MUST NOT be applied to production: catalog, schema version, runtime role verification, backup/restore, deployment and migration compatibility still need coordinated V11 integration. No HTTP call site or production enablement exists. This is intentionally a staged transaction, not end-to-end automatic activation.

## Registered V11 migration candidate

The candidate now registers V11 in db-init. Migration checks the exact V10 catalog before replacing the actor constraint, verifies the V11 catalog before recording version 11, and uses the existing stopped-deployment lock. It retains existing manual rows, ACLs, ledger primary key and foreign key, and enforces a separate automatic TTL of at most 604800 seconds in SQL. The PostgreSQL test exercises drift rejection, real V10-to-V11 upgrade, repeat migration, old row retention, catalog verification and rollback. Projection compatibility expects version 11. Earlier notes describing an unregistered candidate are superseded by this section. No HTTP issuance route has been enabled; no production migration is authorized by this PR. Deployment/backup compatibility requires CI and isolated restore rehearsal before any production rollout.

The pre/post migration catalog check is scoped to the issuance ledger so that unrelated legacy-schema drift is not inadvertently repaired by V11. The ordinary db-check still verifies the full catalog, data and role privileges. The logical-restore fixture now compares both admin and automatic actor rows; the SQL gate rejects an automatic lease exceeding 7 days.

## Approved lifecycle policy revision

Maximum automatic lease is seven days and never exceeds paid expiry. A successful online decision does not imply a new lease issuance. Proposed scheduling: online revalidation every two minutes when active; separate lease refresh no more often than daily under normal healthy operation, including first enrollment and changed authorization revision. Immediate revalidation on actual connectivity recovery, with single-flight and bounded jittered retry. A signed expiry or confirmed denial cannot be used to start a protected operation. Recovery of official campus access remains independent. No runtime route is enabled by this change. Seven days is the maximum offline revocation exposure, not a guarantee that all users may remain offline for seven days.

## Opt-in V2 lease exchange candidate

Three exact paths /api/v2/licenses/lease/{activate,validate,renew} reuse the existing challenge endpoint and same signed online proof. Request adds exactly one canonical 468-character offline_request field. Successful response adds exactly one 542-character offline_grant field. Legacy routes and their exact response field sets remain unchanged. Independent CHEZHI_AUTOMATIC_LEASE is empty by default; development requires HTTPS test mode and production requires HTTPS server deployment plus signer and reviewed catalog. Gateway forwards only the three explicit paths under its existing request and response limits. Reference Go client verifies both outputs, including nonce, scope, device, card correlation, matching revision and paid expiry; no silent fallback on failed exchange. Windows ABI, durable request/receipt promotion, production enablement, server-side issuance volume controls and real end-to-end acceptance remain outstanding.

## Native SDK candidate

Added independent lease ABI 1 and managed optional capability bridge. No change to existing online/offline exports. Exactly 303 output bytes on double-verification success; failures zero the output. Real Windows fixture plus PostgreSQL SDK roundtrip tests added. Client pin and local pending-request/atomic promotion are still outstanding; production disabled.

## Durable automatic issuance budget candidate

Per deployment/card/device/revision, at most four automatic issuances per rolling hour. Same card row lock serializes check and insert across server instances; replay is rejected independently. The bounded indexed lookup is added to the still-unmerged V11 candidate and catalog manifest, not to any deployed migration. Four allows limited recovery of lost delivery, while normal clients refresh daily. The fifth returns 429 with conservative Retry-After 3600; ordinary online validation stays independent. Manual issuance is not counted. Real PostgreSQL HTTP/SDK tests exercise the boundary and no partial output. This bounds per-context issuance, not total database growth; production capacity and archiving remain separate.

## M13 integrated engineering status (2026-12-04)

Supersedes historical candidate/pending wording above, not the production gates. Server PR #20 merged as e8fecd4cf3b12228a81e6269ae45301590711f4b; client PR #7 merged as 97d02f7b7e23e242f7ba737390ea8f69976bd0d1. Both main CI gates passed (13/13 and 5/5). V11, exact opt-in lease routes, durable issuance budget, Windows ABI and DPAPI promotion/renewal are integrated. Combined signed decisions are integrated as a separate opt-in. See [M13 V11 deployment readiness](termux/M13-V11-DEPLOYMENT.md) for the production HOLD and migration order. No live migration or enablement is inferred from CI.
