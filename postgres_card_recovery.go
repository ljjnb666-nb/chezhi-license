package main

import (
	"context"
	"database/sql"
	"encoding/hex"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/proof"
)

// Internal transaction adapter; not an access-control decision.
// No production configuration path initializes it. Namespace is independent
// of the authorization signing scope and must survive signing key rotation.
type cardRecoveryStore struct {
	namespace proof.Digest
	vault     *cardvault.KeyRing
}

func recoveryContext(namespace proof.Digest, card Card) (cardvault.Context, error) {
	ctx := cardvault.Context{Deployment: namespace}
	h, err := hex.DecodeString(card.Hash)
	if err != nil || len(h) != len(ctx.Hash) || hex.EncodeToString(h) != card.Hash {
		return ctx, errDatabase
	}
	id, err := hex.DecodeString(card.ID)
	if err != nil || len(id) != len(ctx.CardID) || hex.EncodeToString(id) != card.ID {
		return ctx, errDatabase
	}
	copy(ctx.Hash[:], h)
	copy(ctx.CardID[:], id)
	return ctx, nil
}

// The caller owns the order/card/audit transaction. No conflict-ignore,
// plaintext persistence, or fallback to digest-only on encryption failure.
func (v *cardRecoveryStore) insertIssued(ctx context.Context, tx *sql.Tx, cards []Card, keys []string) error {
	if v == nil || v.vault == nil || len(cards) == 0 || len(cards) != len(keys) || len(cards) > 100 {
		return errDatabase
	}
	records := make([]cardvault.Record, len(cards))
	for i, card := range cards {
		binding, err := recoveryContext(v.namespace, card)
		if err != nil {
			return errDatabase
		}
		records[i], err = v.vault.Seal(binding, keys[i])
		if err != nil {
			return errDatabase
		}
	}
	for i, r := range records {
		if err := dbExec(ctx, tx, `INSERT INTO chezhi_card_recovery.sealed(card_id,namespace,key_id,nonce,ciphertext)
			VALUES ($1,$2,$3,$4,$5)`, cards[i].ID, v.namespace[:], r.KeyID[:], r.Nonce[:], r.Ciphertext[:]); err != nil {
			return err
		}
	}
	return nil
}
