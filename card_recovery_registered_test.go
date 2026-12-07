package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"github.com/lib/pq"
)

func TestPostgresRegisteredCardRecoveryV12(t *testing.T) {
	s,_:=postgresFixture(t)
	pgInitialize(t,s)
	ctx:=context.Background()
	var name string
	if err:=s.pg.db.QueryRow("SELECT current_database()").Scan(&name); err!=nil {t.Fatal(err)}
	if err:=s.pg.offlineSecurity(ctx,name,"test");err!=nil {t.Fatal(err)}
	if _,err:=s.issue(30,1,0,"test","registered-v12-legacy","admin");err!=nil {t.Fatal(err)}
	ring,err:=cardvault.NewKeyRing(bytes.Repeat([]byte{17},32))
	if err!=nil {t.Fatal(err)}
	role:="recovery_v12_"+randomToken()[:16]
	q:=pq.QuoteIdentifier(role)
	pgExec(t,s,"CREATE ROLE "+q+" LOGIN")
	defer func(){pgExec(t,s,"DROP OWNED BY "+q);pgExec(t,s,"DROP ROLE "+q)}()
	check:=func(want int,present bool) {
		t.Helper()
		version,err:=schemaVersion(ctx,s.pg.db)
		var schema bool
		var cards int
		if err!=nil||version!=want {t.Fatal("unexpected migration version",version,err)}
		if err:=s.pg.db.QueryRow("SELECT to_regnamespace('chezhi_card_recovery') IS NOT NULL,(SELECT count(*) FROM chezhi_cards)").Scan(&schema,&cards);err!=nil||schema!=present||cards!=1 {t.Fatal("migration state mismatch",err)}
	}
	// Missing base runtime grants must roll back DDL, grants and version.
	if err:=s.pg.migrateCardRecovery(ctx,name,role,ring);err==nil {t.Fatal("invalid runtime accepted")}
	check(11,false)
	grants,err:=os.ReadFile("migration/postgres_runtime_grants.sql")
	if err!=nil {t.Fatal(err)}
	pgExec(t,s,strings.ReplaceAll(string(grants),"chezhi_runtime",q))
	if err:=s.pg.migrateCardRecovery(ctx,"wrong-db",role,ring);err==nil {t.Fatal("wrong target accepted")}
	check(11,false)
	status:=func(want string){
		t.Helper()
		got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"test",ring)
		if err!=nil||got!=want {t.Fatal("maintenance status mismatch",got,err)}
	}
	status(recoveryStatusV11)
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,"wrong-db",role,"test",ring);err==nil||got!=""{t.Fatal("wrong database classified")}
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"server",ring);err==nil||got!=""{t.Fatal("wrong deployment mode classified")}
	lease,err:=s.pg.db.BeginTx(ctx,nil)
	if err!=nil{t.Fatal(err)}
	defer lease.Rollback()
	if _,err:=lease.ExecContext(ctx,"SELECT pg_advisory_xact_lock_shared($1)",deploymentLock);err!=nil{t.Fatal(err)}
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"test",ring);err==nil||got!=""{t.Fatal("online database classified")}
	if err:=lease.Rollback();err!=nil{t.Fatal(err)}
	pgExec(t,s,"CREATE SCHEMA chezhi_card_recovery")
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"test",ring);err==nil||got!=""{t.Fatal("unregistered schema classified")}
	pgExec(t,s,"DROP SCHEMA chezhi_card_recovery")
	if err:=s.pg.migrateCardRecovery(ctx,name,role,ring);err!=nil {t.Fatal("registered V12 migration failed",err)}
	status(recoveryStatusV12)
	wrong,err:=cardvault.NewKeyRing(bytes.Repeat([]byte{18},32))
	if err!=nil{t.Fatal(err)}
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"test",wrong);err==nil||got!=""{t.Fatal("wrong key classified")}
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.sealed ADD COLUMN unexpected text")
	if got,err:=s.pg.cardRecoveryMaintenanceStatus(ctx,name,role,"test",ring);err==nil||got!=""{t.Fatal("drifted schema classified")}
	pgExec(t,s,"ALTER TABLE chezhi_card_recovery.sealed DROP COLUMN unexpected")
	status(recoveryStatusV12)
	check(12,true)
	if err:=s.pg.checkSchema(ctx);err!=nil {t.Fatal("registered version rejected",err)}
	if err:=s.pg.verifyDatabase(ctx,"--migrator");err!=nil {t.Fatal("registered V12 check failed",err)}
	if err:=s.pg.migrateCardRecovery(ctx,name,role,ring);err==nil {t.Fatal("V12 migration repeated")}
	if err:=s.pg.migrate(ctx);err==nil {t.Fatal("ordinary db-init accepted registered V12")}
	if err:=s.pg.offlineSecurity(ctx,name,"server");err==nil {t.Fatal("production mode accepted")}
	check(12,true)
}
