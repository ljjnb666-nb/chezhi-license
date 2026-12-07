package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"github.com/lib/pq"
)

const (
	recoveryStatusV11 = "V11_UNMIGRATED"
	recoveryStatusV12 = "V12_REGISTERED"
)

// Report the actual committed database state after an interrupted migration.
// Neither classification grants permission to restart, restore or deploy.
// The caller must still complete the independent backup and acceptance gates.
func (p *postgresStore) cardRecoveryMaintenanceStatus(ctx context.Context,name,role,mode string,ring *cardvault.KeyRing)(string,error){
	if p.deployment!=nil || name=="" || role=="" || ring==nil || (mode!="test"&&mode!="server"){return "",errDatabase}
	ctx,cancel:=context.WithTimeout(ctx,2*time.Minute)
	defer cancel()
	var status string
	err:=p.runTransaction(ctx,&sql.TxOptions{ReadOnly:true},func(ctx context.Context,tx *sql.Tx)error{
		var acquired,match bool
		if err:=tx.QueryRowContext(ctx,"SELECT pg_try_advisory_xact_lock($1),current_database()=$2",deploymentLock,name).Scan(&acquired,&match);err!=nil||!acquired||!match{return errDeployment}
		if err:=verifyMigratorRole(ctx,tx);err!=nil{return err}
		binding,matched,err:=deploymentState(ctx,tx)
		if err!=nil||!matched||binding.mode!=mode{return errDeployment}
		version,err:=schemaVersion(ctx,tx)
		if err!=nil{return err}
		var present bool
		if err:=tx.QueryRowContext(ctx,"SELECT to_regnamespace('chezhi_card_recovery') IS NOT NULL").Scan(&present);err!=nil{return errDatabase}
		if err:=verifyPostgresCatalogVersion(ctx,tx,11,false);err!=nil{return err}
		if err:=verifyPostgresData(ctx,tx,true);err!=nil{return err}
		switch {
		case version==11 && !present:
			status=recoveryStatusV11
		case version==cardRecoveryMigrationVersion && present:
			if err:=verifyCardRecoveryCatalog(ctx,tx);err!=nil{return err}
			v:=&cardRecoveryStore{vault:ring}
			var ns []byte
			if err:=tx.QueryRowContext(ctx,"SELECT namespace FROM chezhi_card_recovery.policy WHERE singleton").Scan(&ns);err!=nil||len(ns)!=len(v.namespace){return errDatabase}
			copy(v.namespace[:],ns)
			if err:=v.checkPolicy(ctx,tx);err!=nil{return err}
			// Check the independent issuance inventory and authenticate every row.
			if err:=verifyCardRecoveryCompleteness(ctx,tx);err!=nil{return err}
			if _,_,err:=readRecoveryInventory(ctx,tx,v);err!=nil{return err}
			status=recoveryStatusV12
		default:
			return errors.New("migration history and recovery schema disagree")
		}
		var allowed bool
		if err:=tx.QueryRowContext(ctx,`SELECT rolcanlogin AND rolname<>current_user
			AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
			AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)
			FROM pg_roles WHERE rolname=$1`,role).Scan(&allowed);err!=nil||!allowed{return errDatabase}
		if err:=dbExec(ctx,tx,"SET LOCAL ROLE "+pq.QuoteIdentifier(role));err!=nil{return err}
		if err:=verifyRuntimeRole(ctx,tx);err!=nil{return err}
		if status==recoveryStatusV12{return verifyCardRecoveryRuntime(ctx,tx)}
		return nil
	})
	if err!=nil{return "",err}
	return status,nil
}

func cardRecoveryStatusCommand(ctx context.Context,args []string)error{
	if len(args)!=3{return errors.New("usage: db-card-recovery-status <database-name> <runtime-role>")}
	mode:=os.Getenv("CHEZHI_MODE")
	if !validCardRecoveryMode(mode,os.Getenv("CHEZHI_CARD_RECOVERY")){return errors.New("status requires matching deployment and feature mode")}
	var retained []string
	if raw:=os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES");raw!=""{retained=strings.Split(raw,string(os.PathListSeparator))}
	ring,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"),retained...)
	if err!=nil{return errors.New("invalid recovery key configuration")}
	dsn,err:=configuredDatabaseURL()
	if err!=nil{return err}
	p,err:=openPostgres(ctx,dsn)
	if err!=nil{return err}
	defer p.db.Close()
	status,err:=p.cardRecoveryMaintenanceStatus(ctx,args[1],args[2],mode,ring)
	if err!=nil{return errors.New("CARD_RECOVERY_MAINTENANCE_HOLD: keep service stopped; verify database, role, keys and backup evidence")}
	fmt.Println("CARD_RECOVERY_MAINTENANCE_STATUS "+status)
	return nil
}
