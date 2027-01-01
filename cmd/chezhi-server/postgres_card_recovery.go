package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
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
	if err := v.checkPolicy(ctx, tx); err != nil {
		return err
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
		if err := dbExec(ctx,tx,"INSERT INTO chezhi_card_recovery.expected(card_id) VALUES($1)",cards[i].ID);err!=nil{return err}
		if err := dbExec(ctx, tx, `INSERT INTO chezhi_card_recovery.sealed(card_id,namespace,key_id,nonce,ciphertext)
			VALUES ($1,$2,$3,$4,$5)`, cards[i].ID, v.namespace[:], r.KeyID[:], r.Nonce[:], r.Ciphertext[:]); err != nil {
			return err
		}
	}
	return nil
}

// Plain SELECT is intentional: the restricted runtime has no policy UPDATE
// privilege. Policy rotation must take the offline deployment lock.
func (v *cardRecoveryStore) checkPolicy(ctx context.Context, tx *sql.Tx) error {
	if v == nil || v.vault == nil || v.namespace == (proof.Digest{}) {
		return errDatabase
	}
	active, err := v.vault.ActiveID()
	if err != nil {
		return errDatabase
	}
	var namespace, keyID []byte
	if err := tx.QueryRowContext(ctx, `SELECT namespace,active_key_id FROM chezhi_card_recovery.policy WHERE singleton`).Scan(&namespace, &keyID); err != nil ||
		!bytes.Equal(namespace, v.namespace[:]) || !bytes.Equal(keyID, active[:]) {
		return errDatabase
	}
	return nil
}

// Internal database operation only. The HTTP boundary must separately enforce
// same-origin POST, CSRF, admin gateway and explicit user intent.
var errCardRecoveryUnavailable = errors.New("card recovery unavailable")

func (p *postgresStore) revealCard(ctx context.Context, cardID string) (string, error) {
	if p.cardVault == nil {
		return "", errCardRecoveryUnavailable
	}
	session, ok := ctx.Value(sharedSessionKey{}).(string)
	if !ok || session == "" {
		return "", errSessionInvalid
	}
	if _, ok := ctx.Value(accountRevisionKey{}).(int64); !ok {
		return "", errSessionInvalid
	}
	if decoded, err := hex.DecodeString(cardID); err != nil || len(decoded) != 12 || hex.EncodeToString(decoded) != cardID {
		return "", errCardRecoveryUnavailable
	}
	var raw string
	err := p.transaction(ctx, nil, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := lockAccountRevision(ctx, tx, false); err != nil {
			return err
		}
		// The account shared lock serializes login/logout and credential changes.
		// Avoid a session row lock requiring additional UPDATE privileges.
		var principal string
		if err := tx.QueryRowContext(ctx, `SELECT s.principal FROM public.chezhi_sessions s
			JOIN public.chezhi_owner o ON o.singleton AND o.revision=s.revision
			WHERE s.token_digest=$1 AND s.principal='admin' AND s.role='owner'
			  AND s.expires>clock_timestamp()`, session).Scan(&principal); err != nil || principal != "admin" {
			return errSessionInvalid
		}
		if err := p.cardVault.checkPolicy(ctx, tx); err != nil {
			return err
		}
		var hash string
		var namespace, kid, nonce, ciphertext []byte
		err := tx.QueryRowContext(ctx, `SELECT c.hash,r.namespace,r.key_id,r.nonce,r.ciphertext
			FROM public.chezhi_cards c JOIN chezhi_card_recovery.sealed r ON r.card_id=c.id
			WHERE c.id=$1`, cardID).Scan(&hash,&namespace,&kid,&nonce,&ciphertext)
		if errors.Is(err, sql.ErrNoRows) {
			var expected bool
			if tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT FROM chezhi_card_recovery.expected WHERE card_id=$1)", cardID).Scan(&expected) != nil || expected {
				return errDatabase
			}
			return errCardRecoveryUnavailable
		}
		if err != nil || !bytes.Equal(namespace,p.cardVault.namespace[:]) || len(kid)!=16 || len(nonce)!=12 || len(ciphertext)!=45 {
			return errDatabase
		}
		var record cardvault.Record
		copy(record.KeyID[:],kid)
		copy(record.Nonce[:],nonce)
		copy(record.Ciphertext[:],ciphertext)
		binding, err := recoveryContext(p.cardVault.namespace, Card{ID:cardID,Hash:hash})
		if err != nil {
			return err
		}
		raw, err = p.cardVault.vault.Open(binding,record)
		if err != nil {
			return errDatabase
		}
		var event [16]byte
		if _,err := rand.Read(event[:]); err != nil {
			return errDatabase
		}
		return dbExec(ctx,tx,`INSERT INTO chezhi_card_recovery.reveal_audit(event_id,card_id,actor) VALUES ($1,$2,'admin')`,event[:],cardID)
	})
	if err != nil {
		return "",err
	}
	return raw,nil
}

// authenticateRecord checks a startup record without returning its plaintext.
func (v *cardRecoveryStore) authenticateRecord(id,hash string,kid,nonce,ciphertext []byte) error {
	var r cardvault.Record
	if len(kid)!=len(r.KeyID)||len(nonce)!=len(r.Nonce)||len(ciphertext)!=len(r.Ciphertext){return errDatabase}
	copy(r.KeyID[:],kid)
	copy(r.Nonce[:],nonce)
	copy(r.Ciphertext[:],ciphertext)
	binding,err:=recoveryContext(v.namespace,Card{ID:id,Hash:hash})
	if err!=nil{return err}
	if _,err:=v.vault.Open(binding,r);err!=nil{return errDatabase}
	return nil
}
