package main

import (
	migrationassets "chezhi.local/licenseprototype/migration"

	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/proof"
	"github.com/lib/pq"
)

const cardRecoveryMigrationVersion = 12

var postgresV12Recovery = migrationassets.PostgresV12Recovery

// Explicit version registration, separate from the V1-V11 db-init path.
// The version row, schema, policy and runtime grants commit together.
func (p *postgresStore) migrateCardRecovery(ctx context.Context, name, role string, ring *cardvault.KeyRing) error {
	return p.migrateCardRecoveryMode(ctx,name,role,ring,"test")
}

func (p *postgresStore) migrateCardRecoveryMode(ctx context.Context,name,role string,ring *cardvault.KeyRing,mode string) error {
	if p.deployment != nil || name == "" || role == "" || ring == nil || (mode!="test" && mode!="server") {
		return errDatabase
	}
	active, err := ring.ActiveID()
	if err != nil { return errDatabase }
	var ns proof.Digest
	if _, err := rand.Read(ns[:]); err != nil || ns == (proof.Digest{}) { return errDatabase }
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return p.runTransaction(ctx, &sql.TxOptions{}, func(ctx context.Context, tx *sql.Tx) error {
		var acquired, match bool
		if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1), current_database()=$2", deploymentLock, name).Scan(&acquired,&match); err != nil || !acquired || !match { return errDeployment }
		if err := dbExec(ctx,tx,"SELECT pg_advisory_xact_lock(39184272002)"); err != nil { return err }
		if err := verifyMigratorRole(ctx,tx); err != nil { return err }
		binding,matched,err := deploymentState(ctx,tx)
		if err != nil || !matched || binding.mode != mode { return errDeployment }
		version,err := schemaVersion(ctx,tx)
		if err != nil || version != 11 { return errors.New("explicit recovery migration requires V11") }
		if err := verifyPostgresCatalogVersion(ctx,tx,11,false); err != nil { return err }
		var allowed bool
		if err := tx.QueryRowContext(ctx,`SELECT rolcanlogin AND rolname<>current_user
			AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
			AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)
			FROM pg_roles WHERE rolname=$1`,role).Scan(&allowed); err != nil || !allowed {
			return errors.New("recovery migration requires a restricted existing runtime role")
		}
		if err := dbExec(ctx,tx,postgresV12Recovery); err != nil { return err }
		if err := dbExec(ctx,tx,"INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)",ns[:],active[:]); err != nil { return err }
		if err := verifyCardRecoveryCatalog(ctx,tx); err != nil { return err }
		q := pq.QuoteIdentifier(role)
		if err := dbExec(ctx,tx,"GRANT USAGE ON SCHEMA chezhi_card_recovery TO "+q+
			"; GRANT SELECT ON chezhi_card_recovery.policy TO "+q+
			"; GRANT SELECT, INSERT ON chezhi_card_recovery.sealed, chezhi_card_recovery.expected TO "+q+
			"; GRANT INSERT ON chezhi_card_recovery.reveal_audit TO "+q); err != nil { return err }
		if err := dbExec(ctx,tx,"INSERT INTO chezhi_schema(version) VALUES ($1)",cardRecoveryMigrationVersion); err != nil { return err }
		// Verify the effective grants as the actual runtime role before commit.
		// The isolated migrator must have SET ROLE permission; failure rolls back.
		if err := dbExec(ctx,tx,"SET LOCAL ROLE "+q); err != nil { return err }
		if err := verifyRuntimeRole(ctx,tx); err != nil { return err }
		return verifyCardRecoveryRuntime(ctx,tx)
	})
}

func cardRecoveryMigrationCommand(ctx context.Context,args []string) error {
	if len(args)!=3 { return errors.New("usage: db-card-recovery-migrate <database-name> <runtime-role>") }
	mode:=os.Getenv("CHEZHI_MODE")
	if !validCardRecoveryMode(mode,os.Getenv("CHEZHI_CARD_RECOVERY")) {
		return errors.New("V12 migration requires an explicit matching deployment and feature mode")
	}
	if os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES")!="" { return errors.New("initial V12 migration accepts only the active key file") }
	ring,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"))
	if err!=nil { return errors.New("invalid recovery key configuration") }
	dsn,err:=configuredDatabaseURL()
	if err!=nil { return err }
	p,err:=openPostgres(ctx,dsn)
	if err!=nil { return err }
	defer p.db.Close()
	err=p.migrateCardRecoveryMode(ctx,args[1],args[2],ring,mode)
	if errors.Is(err,errCommitUnknown) { return errors.New("V12 migration commit outcome unknown; keep service stopped and run db-card-recovery-status with the same target, role and key") }
	return err
}
