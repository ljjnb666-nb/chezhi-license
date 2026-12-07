package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestPostgresCardRecoveryCandidateTransaction(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	ctx := context.Background()
	schema, err := os.ReadFile("migration/card-reveal/schema-candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, s, string(schema))
	key := bytes.Repeat([]byte{7}, 32)
	vault, err := cardvault.NewKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	var namespace proof.Digest
	namespace[0] = 1
	if _, err := s.issue(30, 1, 0, "test", "historical", "admin"); err != nil {
		t.Fatal(err)
	}
	s.pg.cardVault = &cardRecoveryStore{namespace: namespace, vault: vault}
	keys, err := s.issue(30, 2, 0, "test", "sealed-order", "admin")
	if err != nil || len(keys) != 2 {
		t.Fatal("sealed issuance failed", err)
	}
	reopened, err := cardvault.NewKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range keys {
		hash := license.HashKey(raw)
		var ns, kid, nonce, ciphertext []byte
		err = s.pg.db.QueryRowContext(ctx, `SELECT namespace,key_id,nonce,ciphertext FROM chezhi_card_recovery.sealed WHERE card_id=$1`, hash[:24]).Scan(&ns, &kid, &nonce, &ciphertext)
		if err != nil || !bytes.Equal(ns, namespace[:]) || len(kid) != 16 || len(nonce) != 12 || len(ciphertext) != 45 || bytes.Contains(ciphertext, []byte(raw)) {
			t.Fatal("invalid sealed record")
		}
		var r cardvault.Record
		copy(r.KeyID[:], kid)
		copy(r.Nonce[:], nonce)
		copy(r.Ciphertext[:], ciphertext)
		binding, err := recoveryContext(namespace, Card{ID: hash[:24], Hash: hash})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := reopened.Open(binding, r); err != nil || got != raw {
			t.Fatal("recovery failed")
		}
	}
	assertCounts := func() {
		t.Helper()
		var cards, orders, sealed, audits int
		err := s.pg.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM chezhi_cards),(SELECT count(*) FROM chezhi_orders),
			(SELECT count(*) FROM chezhi_card_recovery.sealed),(SELECT count(*) FROM chezhi_audit WHERE action='issue')`).Scan(&cards, &orders, &sealed, &audits)
		if err != nil || cards != 3 || orders != 2 || sealed != 2 || audits != 3 {
			t.Fatal("issuance not atomic", cards, orders, sealed, audits, err)
		}
	}
	assertCounts()
	if keys, err := s.issue(30, 2, 0, "test", "sealed-order", "admin"); err == nil || len(keys) != 0 {
		t.Fatal("duplicate order issued")
	}
	assertCounts()
	// Changing the active key does not invalidate already issued records.
	// The old key remains explicitly retained; no existing ciphertext is rewritten.
	rotated, err := cardvault.NewKeyRing(bytes.Repeat([]byte{9}, 32), key)
	if err != nil {
		t.Fatal(err)
	}
	s.pg.cardVault = &cardRecoveryStore{namespace: namespace, vault: rotated}
	for _, raw := range keys {
		hash := license.HashKey(raw)
		var kid, nonce, ciphertext []byte
		if err := s.pg.db.QueryRowContext(ctx, `SELECT key_id,nonce,ciphertext FROM chezhi_card_recovery.sealed WHERE card_id=$1`, hash[:24]).Scan(&kid, &nonce, &ciphertext); err != nil {
			t.Fatal("historical row unavailable")
		}
		var record cardvault.Record
		copy(record.KeyID[:], kid)
		copy(record.Nonce[:], nonce)
		copy(record.Ciphertext[:], ciphertext)
		binding, err := recoveryContext(namespace, Card{ID: hash[:24], Hash: hash})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := rotated.Open(binding, record); err != nil || got != raw {
			t.Fatal("historical recovery failed after rotation")
		}
	}
	// Fail the second insert after the first succeeds.
	pgExec(t, s, `CREATE FUNCTION chezhi_card_recovery.reject_second() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF (SELECT count(*) FROM chezhi_card_recovery.sealed)>=3 THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER reject_second BEFORE INSERT ON chezhi_card_recovery.sealed FOR EACH ROW EXECUTE FUNCTION chezhi_card_recovery.reject_second()`)
	if keys, err := s.issue(30, 2, 0, "test", "must-rollback", "admin"); err == nil || len(keys) != 0 {
		t.Fatal("partial vault failure exposed keys")
	}
	assertCounts()
	// Failure after all encrypted rows are inserted also rolls back.
	pgExec(t, s, `DROP TRIGGER reject_second ON chezhi_card_recovery.sealed;
	ALTER TABLE chezhi_audit ADD CONSTRAINT reject_new_issue CHECK (action<>'issue') NOT VALID`)
	if keys, err := s.issue(30, 2, 0, "test", "audit-rollback", "admin"); err == nil || len(keys) != 0 {
		t.Fatal("audit failure exposed keys")
	}
	assertCounts()
}
