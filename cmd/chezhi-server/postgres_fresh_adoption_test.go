package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestPostgresFreshAdoptionSetupIsAtomic(t *testing.T) {
	s, _ := postgresFixture(t)
	ctx := context.Background()
	var name string
	if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	var existingRuntime bool
	if err := s.pg.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname='chezhi_runtime')").Scan(&existingRuntime); err != nil || existingRuntime {
		t.Fatalf("fresh adoption requires a disposable cluster without the runtime role: %v", err)
	}
	grants, err := os.ReadFile("migration/postgres_runtime_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	inputs := freshSetupInputs{
		runtimePassword: strings.Repeat("a", 48),
		ownerPassword:   "isolated test owner password",
		runtimeGrants:   string(grants),
	}
	begin := func(t *testing.T) *sql.Tx {
		t.Helper()
		tx, err := s.pg.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		return tx
	}
	t.Run("late failure leaves no partial database", func(t *testing.T) {
		tx := begin(t)
		err := initializeFreshDatabase(ctx, tx, name, inputs, "invalid-key")
		if err == nil || err.Error() != "invalid signing public key" {
			t.Fatalf("expected setup to reach signing after migration and owner initialization, got %v", err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		var empty bool
		if err := s.pg.db.QueryRowContext(ctx, `SELECT to_regclass('public.chezhi_schema') IS NULL
			AND to_regclass('public.chezhi_owner') IS NULL
			AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname='chezhi_runtime')`).Scan(&empty); err != nil || !empty {
			t.Fatalf("rollback left partial initialization: %v", err)
		}
	})
	t.Run("successful setup publishes all writes together", func(t *testing.T) {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		tx := begin(t)
		if err := initializeFreshDatabase(ctx, tx, name, inputs, hex.EncodeToString(public)); err != nil {
			t.Fatal(err)
		}
		var outsideEmpty bool
		if err := s.pg.db.QueryRowContext(ctx, "SELECT to_regclass('public.chezhi_schema') IS NULL").Scan(&outsideEmpty); err != nil || !outsideEmpty {
			t.Fatalf("uncommitted setup is visible outside its transaction: %v", err)
		}
		if err := commitPostgresTransaction(tx, &sql.TxOptions{}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			pgExec(t, s, "DROP OWNED BY chezhi_runtime; DROP ROLE chezhi_runtime")
		})
		var complete bool
		if err := s.pg.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM chezhi_deployment WHERE mode='server')
			AND EXISTS (SELECT FROM chezhi_owner)
			AND EXISTS (SELECT FROM chezhi_signing_policy WHERE public_key=$1)
			AND has_table_privilege('chezhi_runtime', 'public.chezhi_cards', 'SELECT')`, hex.EncodeToString(public)).Scan(&complete); err != nil || !complete {
			t.Fatalf("incomplete setup transaction: %v", err)
		}
	})
}
