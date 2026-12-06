# Paid-order delivery recovery (S1): HOLD

The issue operation commits the order and its card hashes before returning the
only copy of the plaintext card keys. If the browser does not receive that
response, finding the existing order confirms issuance, not delivery. The
masked card list, a backup, or a retry with the same order number cannot
recover those keys. This affects existing orders as well as new ones.

Until a same-order recovery path is implemented, do not create another paid
order just to make the error disappear: the dashboard counts it as another
sale. Check the original order and whether any of its cards were activated.
If delivery is uncertain, have the owner reconcile it manually with the
buyer; do not revoke an activated card on this assumption.

## Proposed design for a separate reviewed migration

Keep each card ID derived from its hash. Add an immutable paid-unit slot to
track the original sale independently of the history of card replacements.
For a replacement, retain the old card ID, revoke it and insert the new card
with its own ID in that slot. Preserve both cards' audit relationships and
allow only one current card per slot, with no additional charge or changes
to the original order terms. Adjust the order/revenue queries and optional
dashboard projection to count paid units rather than replacement records.

Expose the action only after an authenticated owner explicitly confirms the
exact order and cards. Check the expected current IDs and lock the affected
cards in the same transaction as the entitlement change. Reject if a card
was activated, revoked or changed since the confirmation, or if the caller's
account revision changed. Fail the whole batch if any selected card is no
longer eligible. Preserve the binding and authorization-epoch invariants;
write an append-only audit link from every old card to its replacement.
Return new plaintext only after commit; never write it to the database, logs
or backups. A second lost response must be recoverable under the same policy,
without an extra sale. Do not broaden normal runtime write permissions; review
a bounded operation with the database privilege profile before deployment.

Required isolated acceptance: original and replacement deadlines and terms,
order quantity and revenue before/after each replacement, restart and lost
response, concurrent activation vs replacement, concurrent replacement,
non-owner denial, old card denial, new card success, audit and backup/restore,
restricted runtime grants, projected vs authoritative dashboard parity, and
an approved migration rehearsal before touching production.
