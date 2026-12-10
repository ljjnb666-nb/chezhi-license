package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

// Rehearse the exact candidate DDL and policy bootstrap on an existing V11
// database, without registering V12 or enabling production. The final
// migration must preserve these invariants under its own deployment lock.
func TestPostgresCardRecoveryV12MigrationRehearsal(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	ctx := context.Background()
	var name string
	if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if err := s.pg.offlineSecurity(ctx, name, "test"); err != nil {
		t.Fatal(err)
	}
	keys, err := s.issue(30, 1, 0, "test", "v12-migration-legacy", "admin")
	if err != nil || len(keys) != 1 {
		t.Fatal("legacy fixture issuance failed", err)
	}
	hash := license.HashKey(keys[0])
	schema, err := os.ReadFile("migration/card-reveal/schema-candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := cardvault.NewKeyRing(bytes.Repeat([]byte{17}, 32))
	if err != nil {
		t.Fatal(err)
	}
	active, err := ring.ActiveID()
	if err != nil {
		t.Fatal(err)
	}
	var ns proof.Digest
	ns[0] = 1
	injected := errors.New("injected migration rollback")

	rehearse := func(fail bool) error {
		return s.pg.runTransaction(ctx, &sql.TxOptions{}, func(ctx context.Context, tx *sql.Tx) error {
			var acquired bool
			if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", deploymentLock).Scan(&acquired); err != nil || !acquired {
				return errDeployment
			}
			if err := verifyMigratorRole(ctx, tx); err != nil {
				return err
			}
			binding, matched, err := deploymentState(ctx, tx)
			if err != nil || !matched || binding.mode != "test" {
				return errDeployment
			}
			version, err := schemaVersion(ctx, tx)
			if err != nil || version != 11 {
				return errDatabase
			}
			if err := verifyPostgresCatalogVersion(ctx, tx, 11, true); err != nil {
				return err
			}
			if err := dbExec(ctx, tx, string(schema)); err != nil {
				return err
			}
			if err := dbExec(ctx, tx, "INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)", ns[:], active[:]); err != nil {
				return err
			}
			if fail {
				return injected
			}
			return verifyCardRecoveryCatalog(ctx, tx)
		})
	}

	assertState := func(present bool) {
		t.Helper()
		var schemaPresent bool
		var cards, orders, audits int
		var savedHash string
		version, err := schemaVersion(ctx, s.pg.db)
		if err != nil || version != 11 {
			t.Fatal("rehearsal changed registered migration version", version, err)
		}
		err = s.pg.db.QueryRowContext(ctx, `SELECT to_regnamespace('chezhi_card_recovery') IS NOT NULL,
			(SELECT count(*) FROM chezhi_cards),
			(SELECT count(*) FROM chezhi_orders),
			(SELECT count(*) FROM chezhi_audit WHERE action='issue'),
			(SELECT hash FROM chezhi_cards WHERE id=$1)`, hash[:24]).Scan(&schemaPresent, &cards, &orders, &audits, &savedHash)
		if err != nil || schemaPresent != present || cards != 1 || orders != 1 || audits != 1 || savedHash != hash {
			t.Fatal("migration changed legacy state", err)
		}
	}

	assertState(false)
	// Hold the same shared lease lock used by a live deployment, but in a
	// separate transaction to avoid attaching the fixture store permanently.
	lease, err := s.pg.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Rollback()
	if _, err := lease.ExecContext(ctx, "SELECT pg_advisory_xact_lock_shared($1)", deploymentLock); err != nil {
		t.Fatal(err)
	}
	if err := rehearse(false); !errors.Is(err, errDeployment) {
		t.Fatal("online migration was not blocked", err)
	}
	if err := lease.Rollback(); err != nil {
		t.Fatal(err)
	}
	assertState(false)
	if err := rehearse(true); !errors.Is(err, injected) {
		t.Fatal("did not reach post-DDL rollback point", err)
	}
	assertState(false)
	if err := rehearse(false); err != nil {
		t.Fatal("offline migration rehearsal failed", err)
	}
	assertState(true)
	checkCatalog := func() error {
		return s.pg.runTransaction(ctx, &sql.TxOptions{ReadOnly:true}, verifyCardRecoveryCatalog)
	}
	if err := checkCatalog(); err != nil { t.Fatal("valid recovery catalog rejected", err) }
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.sealed DROP CONSTRAINT sealed_key_id_nonce_key")
	if err := checkCatalog(); err == nil { t.Fatal("missing nonce uniqueness accepted") }
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.sealed ADD CONSTRAINT sealed_key_id_nonce_key UNIQUE(key_id,nonce)")
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.policy ADD COLUMN unexpected text")
	if err := checkCatalog(); err == nil { t.Fatal("unexpected column accepted") }
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.policy DROP COLUMN unexpected")
	if err := checkCatalog(); err != nil { t.Fatal("restored catalog rejected", err) }
	var policies, sealed, reveals int
	if err := s.pg.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM chezhi_card_recovery.policy WHERE namespace=$1 AND active_key_id=$2),
		(SELECT count(*) FROM chezhi_card_recovery.sealed),
		(SELECT count(*) FROM chezhi_card_recovery.reveal_audit)`, ns[:], active[:]).Scan(&policies, &sealed, &reveals); err != nil || policies != 1 || sealed != 0 || reveals != 0 {
		t.Fatal("invalid bootstrap or fabricated historical recovery data", err)
	}
	if err := rehearse(false); err == nil {
		t.Fatal("unregistered existing schema silently adopted")
	}
	assertState(true)
	if keys, err := s.issue(30, 1, 0, "test", "v12-disabled-issuer", "admin"); err == nil || len(keys) != 0 {
		t.Fatal("issuer bypassed unconfigured recovery schema")
	}
	assertState(true)
}
