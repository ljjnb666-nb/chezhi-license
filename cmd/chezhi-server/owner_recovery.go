package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

type ownerRecoveryTarget struct {
	database   string
	deployment string
}

func ownerResetCommand(ctx context.Context, args []string) error {
	if len(args) != 3 || args[1] == "" {
		return errors.New("usage: db-owner-reset <database-name> <deployment-id>")
	}
	target := ownerRecoveryTarget{database: args[1], deployment: args[2]}
	id, err := hex.DecodeString(target.deployment)
	if err != nil || len(id) != 32 || hex.EncodeToString(id) != target.deployment {
		return errors.New("deployment ID must be 64 lowercase hexadecimal characters")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("administrator recovery requires an interactive terminal")
	}
	if os.Getenv("CHEZHI_DATABASE_URL") != "" {
		return errors.New("administrator recovery requires a protected CHEZHI_DATABASE_URL_FILE")
	}
	dsn, err := readOwnerRecoveryURL(os.Getenv("CHEZHI_DATABASE_URL_FILE"))
	if err != nil {
		return err
	}
	if err := checkOwnerRecoveryURL(dsn); err != nil {
		return err
	}
	p, err := openPostgres(ctx, dsn)
	if err != nil {
		return err
	}
	defer p.db.Close()
	if err := p.recoverOwner(ctx, target, func() ([]byte, error) {
		return promptOwnerRecovery(ctx, os.Stdin)
	}); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Administrator password reset; prior administrator sessions revoked.")
	return nil
}

func readOwnerRecoveryURL(path string) (string, error) {
	invalid := errors.New("administrator recovery requires a protected regular PostgreSQL URL file")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return "", invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return "", invalid
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !ownerRecoveryFileProtected(file, opened) {
		return "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	defer clear(data)
	if err != nil || len(data) == 0 || len(data) > 4096 {
		return "", invalid
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}

func checkOwnerRecoveryURL(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil || u.User.Username() == "" {
		return errors.New("administrator recovery requires an explicit PostgreSQL URL")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || u.Fragment != "" {
		return errors.New("administrator recovery requires a literal loopback PostgreSQL address")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("invalid PostgreSQL URL options")
	}
	for key, values := range query {
		switch key {
		case "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout", "application_name":
			if len(values) == 1 {
				continue
			}
		}
		return errors.New("unsupported PostgreSQL URL option for administrator recovery")
	}
	return nil
}

func promptOwnerRecovery(ctx context.Context, input *os.File) ([]byte, error) {
	fd := int(input.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, errors.New("cannot read terminal state for hidden input")
	}
	defer term.Restore(fd, state)
	type result struct {
		password []byte
		err      error
	}
	output := make(chan result)
	go func() {
		password, err := readConfirmedOwnerPassword(ctx, fd)
		select {
		case output <- result{password, err}:
		case <-ctx.Done():
			clear(password)
		}
	}()
	select {
	case r := <-output:
		return r.password, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func readConfirmedOwnerPassword(ctx context.Context, fd int) ([]byte, error) {
	fmt.Fprint(os.Stderr, "New administrator password: ")
	password, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil || !validOwnerPassword(string(password)) {
		clear(password)
		return nil, errors.New("password must contain at least 14 characters and at most 128 UTF-8 bytes")
	}
	if err := ctx.Err(); err != nil {
		clear(password)
		return nil, err
	}
	fmt.Fprint(os.Stderr, "Confirm new administrator password: ")
	confirmation, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	defer clear(confirmation)
	if err != nil || !bytes.Equal(password, confirmation) {
		clear(password)
		return nil, errors.New("password confirmation failed")
	}
	return password, nil
}

func verifyOwnerRecoveryTarget(ctx context.Context, tx *sql.Tx, target ownerRecoveryTarget) error {
	var named bool
	if tx.QueryRowContext(ctx, "SELECT current_database()=$1", target.database).Scan(&named) != nil {
		return errDatabase
	}
	if !named {
		return errors.New("connected PostgreSQL database does not match recovery target")
	}
	if err := verifyMigratorRole(ctx, tx); err != nil {
		return err
	}
	if version, err := schemaVersion(ctx, tx); err != nil || version != len(postgresMigrations) {
		return errors.New("administrator recovery requires the current PostgreSQL schema")
	}
	_, bound, err := deploymentState(ctx, tx)
	if err != nil || !bound {
		return errors.New("administrator recovery requires the existing bound database")
	}
	policy, err := readSigningPolicy(ctx, tx)
	if err != nil || policy == nil || hex.EncodeToString(policy.scope.Deployment[:]) != target.deployment {
		return errors.New("confirmation does not match the existing signing deployment ID")
	}
	return nil
}

func (p *postgresStore) recoverOwner(ctx context.Context, target ownerRecoveryTarget, readPassword func() ([]byte, error)) error {
	preflight, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := p.db.Conn(preflight)
	if err != nil {
		return errDatabase
	}
	defer closeDeploymentConnection(conn)
	var locked bool
	if conn.QueryRowContext(preflight, "SELECT pg_try_advisory_lock($1)", deploymentLock).Scan(&locked) != nil {
		return errDatabase
	}
	if !locked {
		return errors.New("PostgreSQL deployment is online or another maintenance operation is running")
	}
	check, err := conn.BeginTx(preflight, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return errDatabase
	}
	defer check.Rollback()
	if err := verifyOwnerRecoveryTarget(preflight, check, target); err != nil {
		return err
	}
	var ownerExists bool
	if check.QueryRowContext(preflight, "SELECT EXISTS(SELECT FROM chezhi_owner)").Scan(&ownerExists) != nil {
		return errDatabase
	}
	if !ownerExists {
		return errors.New("administrator recovery requires an existing administrator")
	}
	if err := check.Rollback(); err != nil {
		return errDatabase
	}
	cancel()

	password, err := readPassword()
	defer clear(password)
	if err != nil {
		return err
	}
	if !validOwnerPassword(string(password)) {
		return errors.New("password must contain at least 14 characters and at most 128 UTF-8 bytes")
	}
	credential := deriveOwnerCredential(string(password))
	writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	tx, err := conn.BeginTx(writeCtx, nil)
	if err != nil {
		return errDatabase
	}
	defer tx.Rollback()
	if err := verifyOwnerRecoveryTarget(writeCtx, tx, target); err != nil {
		return err
	}
	_, err = changeAccountInTransaction(writeCtx, tx, Audit{At: time.Now().UTC(), Action: "password_changed", Actor: "local_operator"}, "admin",
		func(ctx context.Context, tx *sql.Tx, revision int64) error {
			var current ownerCredential
			if tx.QueryRowContext(ctx, "SELECT version,salt,digest FROM chezhi_owner WHERE singleton FOR UPDATE").Scan(&current.Version, &current.Salt, &current.Digest) != nil {
				return errDatabase
			}
			gateway := adminGateway{owner: &current}
			if gateway.verifyOwner(string(password)) {
				return errors.New("new administrator password must differ from the current password")
			}
			return writeOwner(ctx, tx, credential, revision)
		})
	if err != nil {
		return err
	}
	return commitPostgresTransaction(tx, nil)
}
