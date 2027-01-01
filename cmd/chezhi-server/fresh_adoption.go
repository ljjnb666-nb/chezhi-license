package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/lib/pq"
)

type oneConnection struct {
	driver.Connector
	opened atomic.Bool
}

func (c *oneConnection) Connect(ctx context.Context) (driver.Conn, error) {
	if !c.opened.CompareAndSwap(false, true) {
		return nil, errors.New("fresh adoption cannot reconnect")
	}
	return c.Connector.Connect(ctx)
}

func receipt(name, value string) error {
	f, err := os.OpenFile("/fresh-state/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(value + "\n"); err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		return closed
	}
	return syncFreshDirectory("/fresh-state")
}

func syncFreshDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func freshAdoption(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("fresh adoption requires the approved database OID")
	}
	oid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil || oid == 0 {
		return errors.New("invalid database OID")
	}
	inputs, err := readFreshSetupInputs()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	dsn, err := configuredDatabaseURL()
	if err != nil {
		return err
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Path != "/chezhi" || parsed.Host != "127.0.0.1" {
		return errors.New("fresh adoption requires the fixed local database")
	}
	cfg, err := pq.NewConfig(dsn)
	if err != nil {
		return err
	}
	cfg.ConnectTimeout = 3 * time.Second
	cfg.Options += " -c search_path=public -c statement_timeout=8000 -c lock_timeout=5000"
	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return err
	}
	target := &postgresStore{db: sql.OpenDB(&oneConnection{Connector: connector})}
	defer target.db.Close()
	target.db.SetMaxOpenConns(1)
	target.db.SetMaxIdleConns(1)
	conn, err := target.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	parsed.Path = "/postgres"
	control, err := openPostgres(ctx, parsed.String())
	if err != nil {
		return err
	}
	defer control.db.Close()

	// The transaction retires the name-to-OID race against catalog writers
	// until the admission barrier commits. Do not disconnect other sessions.
	barrier, err := control.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer barrier.Rollback()
	if _, err = barrier.ExecContext(ctx, "LOCK TABLE pg_catalog.pg_database IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	var bound bool
	if err = barrier.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_database
		WHERE datname='chezhi' AND oid=$1 AND datallowconn AND NOT datistemplate
		AND datdba=(SELECT oid FROM pg_roles WHERE rolname=current_user))`, oid).Scan(&bound); err != nil || !bound {
		return errors.New("approved database admission state differs")
	}
	if _, err = barrier.ExecContext(ctx, "ALTER DATABASE chezhi ALLOW_CONNECTIONS false"); err != nil {
		return err
	}
	var fenceXID string
	if err := barrier.QueryRowContext(ctx, "SELECT pg_current_xact_id()::text").Scan(&fenceXID); err != nil {
		return err
	}
	if err := receipt("fence-xid", fenceXID); err != nil {
		return err
	}
	if err = barrier.Commit(); err != nil {
		return err
	}

	// With admission closed, reject existing sessions as well as backends
	// that obtained the shared database object lock during startup.
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := freshSnapshot(ctx, tx, oid, false); err != nil {
		return err
	}
	var xid string
	if err := tx.QueryRowContext(ctx, "SELECT pg_current_xact_id()::text").Scan(&xid); err != nil {
		return err
	}
	if err := receipt("migration-xid", xid); err != nil {
		return err
	}
	const signingDir = "/fresh-signing"
	if err := generateSigningKey(signingDir + "/seed"); err != nil {
		return err
	}
	if err := syncFreshDirectory(signingDir); err != nil {
		return err
	}
	private, err := loadSigningKey()
	if err != nil {
		return err
	}
	public := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	// Commit all database setup together. The durable seed is available before
	// any database transaction can commit a policy that refers to it.
	if err := initializeFreshDatabase(ctx, tx, "chezhi", inputs, public); err != nil {
		return err
	}
	if err := commitPostgresTransaction(tx, &sql.TxOptions{}); err != nil {
		return err
	}
	if err := receipt("private-bootstrap-committed", xid); err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return err
	}
	if err := target.printSigningInfo(ctx); err != nil {
		return err
	}
	if err := target.db.Close(); err != nil {
		return err
	}
	return finishFreshFence(ctx, control.db, oid)
}

type freshSetupInputs struct {
	runtimePassword string
	ownerPassword   string
	runtimeGrants   string
}

func readFreshSetupInputs() (freshSetupInputs, error) {
	pw, err := readProtectedInput("CHEZHI_FRESH_RUNTIME_PASSWORD_FILE", 80)
	if err != nil || !regexp.MustCompile("^[a-f0-9]{48}$").MatchString(pw) {
		return freshSetupInputs{}, errors.New("invalid protected runtime password")
	}
	owner, err := readProtectedInput("CHEZHI_OWNER_PASSWORD_FILE", 130)
	if err != nil {
		return freshSetupInputs{}, err
	}
	if !validOwnerPassword(owner) {
		return freshSetupInputs{}, errors.New("invalid protected owner password")
	}
	if os.Getenv("CHEZHI_SIGNING_KEY_FILE") != "/fresh-signing/seed" {
		return freshSetupInputs{}, errors.New("fresh adoption requires the fixed signing key path")
	}
	grants, err := os.ReadFile("/inputs/runtime-grants.sql")
	if err != nil || len(grants) == 0 || len(grants) > 65536 {
		return freshSetupInputs{}, errors.New("cannot load signed runtime grants")
	}
	return freshSetupInputs{runtimePassword: pw, ownerPassword: owner, runtimeGrants: string(grants)}, nil
}

func initializeFreshDatabase(ctx context.Context, tx *sql.Tx, name string, inputs freshSetupInputs, public string) error {
	if err := migrateInTransaction(ctx, tx); err != nil {
		return err
	}
	database := pq.QuoteIdentifier(name)
	if err := dbExec(ctx, tx, "CREATE ROLE chezhi_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT NOBYPASSRLS PASSWORD "+pq.QuoteLiteral(inputs.runtimePassword)+
		"; REVOKE CONNECT,TEMPORARY ON DATABASE "+database+" FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CONNECT ON DATABASE "+database+" TO chezhi_runtime;"+inputs.runtimeGrants); err != nil {
		return err
	}
	if err := offlineSecurityInTransaction(ctx, tx, name, "server", &offlineSecurityResult{}); err != nil {
		return err
	}
	if err := initializeOwnerInTransaction(ctx, tx, inputs.ownerPassword); err != nil {
		return err
	}
	return setSigningPolicyInTransaction(ctx, tx, name, "none", public)
}

func finishFreshFence(ctx context.Context, db *sql.DB, oid uint64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "LOCK TABLE pg_catalog.pg_database IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	var ok bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_database WHERE datname='chezhi' AND oid=$1 AND NOT datallowconn)
		AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datid=$1)
		AND NOT EXISTS (SELECT FROM pg_locks WHERE locktype='object' AND classid='pg_database'::regclass AND objid=$1)`, oid).Scan(&ok); err != nil || !ok {
		return errors.New("cannot confirm ownership of database admission fence")
	}
	if _, err = tx.ExecContext(ctx, "ALTER DATABASE chezhi ALLOW_CONNECTIONS true"); err != nil {
		return err
	}
	return tx.Commit()
}

// Both the isolated observation and the guarded initial DDL use the same
// versioned SQL compiled into the signed origin.
func freshSnapshot(ctx context.Context, tx *sql.Tx, oid uint64, allowConnections bool) error {
	var noStartup bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT FROM pg_locks
		WHERE locktype='object' AND classid='pg_database'::regclass
		AND objid=$1 AND pid IS DISTINCT FROM pg_backend_pid())`, oid).Scan(&noStartup); err != nil || !noStartup {
		return errors.New("database startup lock is still occupied")
	}
	// A pre-fence startup publishes its activity before releasing its lock.
	// Observe startup locks first, then fresh activity, in that order.
	if _, err := tx.ExecContext(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
		return err
	}
	var empty bool
	if err := tx.QueryRowContext(ctx, freshEmptySQL, oid, allowConnections).Scan(&empty); err != nil || !empty {
		return errors.New("fresh database identity, contents or writer admission differs")
	}
	return nil
}

//go:embed fresh_empty.sql
var freshEmptySQL string
