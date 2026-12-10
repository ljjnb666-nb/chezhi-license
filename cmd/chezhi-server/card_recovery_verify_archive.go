package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"chezhi.local/licenseprototype/internal/cardvault"
	"github.com/lib/pq"
)

// Verify the restored vault against the exact independently selected archive.
// This does not restore anything and does not certify ordinary mutable data,
// real client behavior, off-device custody, or authorize pruning.
func (p *postgresStore) verifyRestoredArchive(ctx context.Context,name,role string,ring *cardvault.KeyRing,wire []byte)error{
	if role==""||ring==nil{return errDatabase}
	payload,err:=ring.OpenArchive(wire)
	if err!=nil{return err}
	defer clear(payload)
	var expected recoveryArchive
	if json.Unmarshal(payload,&expected)!=nil||expected.Version!=1||expected.Rows==nil||expected.CardCount<0||expected.CardCount>recoveryArchiveMaxCards||len(expected.Rows)>expected.CardCount{return errDatabase}
	canonical,err:=json.Marshal(expected)
	if err!=nil{return errDatabase}
	defer clear(canonical)
	if !bytes.Equal(canonical,payload){return errDatabase}
	return p.offlineCardRecovery(ctx,name,ring,func(ctx context.Context,tx *sql.Tx,v *cardRecoveryStore)error{
		if err:=verifyCardRecoveryCompleteness(ctx,tx);err!=nil{return err}
		if err:=verifyPostgresCatalogVersion(ctx,tx,11,false);err!=nil{return err}
		if err:=verifyPostgresData(ctx,tx,true);err!=nil{return err}
		actual,_,err:=readRecoveryInventory(ctx,tx,v)
		if err!=nil{return err}
		encoded,err:=json.Marshal(actual)
		if err!=nil{return errDatabase}
		defer clear(encoded)
		if !bytes.Equal(encoded,payload){return errors.New("restored vault differs from selected archive")}
		var allowed bool
		if err:=tx.QueryRowContext(ctx,`SELECT rolcanlogin AND rolname<>current_user
			AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
			AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)
			FROM pg_roles WHERE rolname=$1`,role).Scan(&allowed);err!=nil||!allowed{return errDatabase}
		if err:=dbExec(ctx,tx,"SET LOCAL ROLE "+pq.QuoteIdentifier(role));err!=nil{return err}
		if err:=verifyRuntimeRole(ctx,tx);err!=nil{return err}
		return verifyCardRecoveryRuntime(ctx,tx)
	})
}

func cardRecoveryVerifyArchiveCommand(ctx context.Context,args []string)error{
	mode:=os.Getenv("CHEZHI_MODE")
	if len(args)!=5||!validCardRecoveryMode(mode,os.Getenv("CHEZHI_CARD_RECOVERY"))||os.Getenv("CHEZHI_DATABASE_URL_FILE")==""||os.Getenv("CHEZHI_DATABASE_URL")!=""{
		return errors.New("usage: db-card-recovery-verify-archive <database> <runtime-role> <absolute-archive> <trusted-sha256>; protected database URL and explicit mode required")
	}
	var retained []string
	if raw:=os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES");raw!=""{retained=strings.Split(raw,string(os.PathListSeparator))}
	ring,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"),retained...)
	if err!=nil{return errors.New("invalid recovery key configuration")}
	wire,err:=readRecoveryArchive(args[3],args[4])
	if err!=nil{return errors.New("archive input or trusted digest invalid")}
	dsn,err:=configuredDatabaseURL();if err!=nil{return err}
	p,err:=openPostgres(ctx,dsn);if err!=nil{return err};defer p.db.Close()
	ctx=context.WithValue(ctx,recoveryArchiveModeKey{},mode)
	if err:=p.verifyRestoredArchive(ctx,args[1],args[2],ring,wire);err!=nil{return errors.New("RESTORED_ARCHIVE_HOLD: stop all writers; verify target identity, roles, selected archive and keys")}
	fmt.Printf("RESTORED_ARCHIVE_MATCH sha256=%s full_recovery_receipt=false\n",args[4])
	return nil
}
