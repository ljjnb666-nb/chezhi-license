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
	if _, err := s.issue(30, 1, 0, "test", "historical", "admin"); err != nil {
		t.Fatal(err)
	}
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
	active, err := vault.ActiveID()
	if err != nil { t.Fatal(err) }
	pgExec(t,s,`INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)`,namespace[:],active[:])
	if keys,err:=s.issue(30,1,0,"test","disabled-vault","admin");err==nil||len(keys)!=0 { t.Fatal("registered vault bypassed") }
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
		var cards, orders, sealed, audits, expected int
		err := s.pg.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM chezhi_cards),(SELECT count(*) FROM chezhi_orders),
			(SELECT count(*) FROM chezhi_card_recovery.sealed),(SELECT count(*) FROM chezhi_audit WHERE action='issue'),
			(SELECT count(*) FROM chezhi_card_recovery.expected)`).Scan(&cards, &orders, &sealed, &audits, &expected)
		if err != nil || cards != 3 || orders != 2 || sealed != 2 || audits != 3 || expected != 2 {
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
	if keys,err:=s.issue(30,1,0,"test","wrong-policy","admin");err==nil||len(keys)!=0 { t.Fatal("unregistered active key accepted") }
	assertCounts()
	active, err = rotated.ActiveID()
	if err != nil { t.Fatal(err) }
	pgExec(t,s,`UPDATE chezhi_card_recovery.policy SET active_key_id=$1 WHERE singleton`,active[:])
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
	// Database session and owner revision are required even for the internal adapter.
	pgExec(t,s,`UPDATE chezhi_config SET accounts_revision=1 WHERE singleton;
	INSERT INTO chezhi_owner(singleton,version,salt,digest,revision) VALUES(true,1,repeat('a',64),repeat('b',64),1);
	INSERT INTO chezhi_sessions(token_digest,principal,role,revision,expires) VALUES
	(repeat('c',64),'admin','owner',1,clock_timestamp()+interval '1 hour'),
	(repeat('d',64),'staff','operator',1,clock_timestamp()+interval '1 hour'),
	(repeat('e',64),'admin','owner',1,clock_timestamp()-interval '1 hour')`)
	ownerCtx:=context.WithValue(context.WithValue(ctx,accountRevisionKey{},int64(1)),sharedSessionKey{},string(bytes.Repeat([]byte("c"),64)))
	cardID:=license.HashKey(keys[0])[:24]
	if raw,err:=s.pg.revealCard(ownerCtx,cardID);err!=nil||raw!=keys[0] { t.Fatal("owner recovery failed",err) }
	for _,bad:=range []context.Context{
		ctx,
		context.WithValue(ownerCtx,sharedSessionKey{},string(bytes.Repeat([]byte("d"),64))),
		context.WithValue(ownerCtx,sharedSessionKey{},string(bytes.Repeat([]byte("e"),64))),
		context.WithValue(ownerCtx,accountRevisionKey{},int64(0)),
	}{
		if raw,err:=s.pg.revealCard(bad,cardID);err==nil||raw!="" { t.Fatal("unauthorized reveal") }
	}
	var historical string
	if err:=s.pg.db.QueryRowContext(ctx,`SELECT id FROM chezhi_cards WHERE ref='historical'`).Scan(&historical);err!=nil { t.Fatal(err) }
	if raw,err:=s.pg.revealCard(ownerCtx,historical);err==nil||raw!="" { t.Fatal("historical card unexpectedly recoverable") }
	pgExec(t,s,`ALTER TABLE chezhi_card_recovery.reveal_audit ADD CONSTRAINT reject_reveal CHECK (false) NOT VALID`)
	if raw,err:=s.pg.revealCard(ownerCtx,cardID);err==nil||raw!="" { t.Fatal("audit failure exposed key") }
	var reveals int
	if err:=s.pg.db.QueryRowContext(ctx,`SELECT count(*) FROM chezhi_card_recovery.reveal_audit WHERE card_id=$1 AND actor='admin'`,cardID).Scan(&reveals);err!=nil||reveals!=1 { t.Fatal("incorrect reveal audit count",reveals,err) }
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
