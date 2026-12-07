package main

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/proof"
	"github.com/lib/pq"
)

func TestCardRecoveryConfigFence(t *testing.T) {
	for _, tc:=range []struct{mode string;c serverConfig;ok bool}{
		{"server",serverConfig{},true},
		{"server",serverConfig{secure:true,cardRecoveryMode:"production",cardRecoveryActive:"key"},true},
		{"server",serverConfig{cardRecoveryMode:"production",cardRecoveryActive:"key"},false},
		{"test",serverConfig{secure:true,cardRecoveryMode:"development",cardRecoveryActive:"key"},true},
		{"server",serverConfig{secure:true,cardRecoveryMode:"development",cardRecoveryActive:"key"},false},
		{"test",serverConfig{secure:true,cardRecoveryMode:"production",cardRecoveryActive:"key"},false},
		{"test",serverConfig{cardRecoveryMode:"development",cardRecoveryActive:"key"},false},
		{"test",serverConfig{secure:true,cardRecoveryActive:"key"},false},
		{"test",serverConfig{secure:true,cardRecoveryMode:"development"},false},
		{"test",serverConfig{secure:true,cardRecoveryMode:"development",cardRecoveryActive:"key",cardRecoveryRetained:[]string{""}},false},
	}{
		if got:=validateCardRecoveryConfig(tc.c,tc.mode)==nil;got!=tc.ok {t.Fatal("configuration fence mismatch")}
	}
}

func TestPostgresCardRecoveryStartupRestrictedRole(t *testing.T) {
	if runtime.GOOS=="windows" {t.Skip("PostgreSQL fixture uses POSIX private files")}
	s,dsn:=postgresFixture(t)
	pgInitialize(t,s)
	ctx:=context.Background()
	if err:=s.pg.initializeOwner(ctx,"isolated recovery readiness owner password");err!=nil {t.Fatal(err)}
	var name string
	if err:=s.pg.db.QueryRow("SELECT current_database()").Scan(&name);err!=nil {t.Fatal(err)}
	if err:=s.pg.offlineSecurity(ctx,name,"test");err!=nil {t.Fatal(err)}
	if err:=s.pg.configureCardRecovery(ctx,serverConfig{demo:true});err!=nil {t.Fatal("default-off regression",err)}
	schema,err:=os.ReadFile("migration/card-reveal/schema-candidate.sql")
	if err!=nil {t.Fatal(err)}
	pgExec(t,s,string(schema))
	dir:=t.TempDir()
	oldFile,newFile:=filepath.Join(dir,"old"),filepath.Join(dir,"active")
	oldKey,newKey:=bytes.Repeat([]byte{7},32),bytes.Repeat([]byte{9},32)
	if err:=os.WriteFile(oldFile,oldKey,0600);err!=nil {t.Fatal(err)}
	if err:=os.WriteFile(newFile,newKey,0600);err!=nil {t.Fatal(err)}
	oldRing,err:=cardvault.NewKeyRing(oldKey)
	if err!=nil {t.Fatal(err)}
	oldID,err:=oldRing.ActiveID()
	if err!=nil {t.Fatal(err)}
	var ns proof.Digest
	ns[0]=1
	pgExec(t,s,`INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)`,ns[:],oldID[:])
	s.pg.cardVault=&cardRecoveryStore{namespace:ns,vault:oldRing}
	if keys,err:=s.issue(30,2,0,"test","startup-recovery-fixture","admin");err!=nil||len(keys)!=2 {t.Fatal("fixture issuance failed",err)}
	newRing,err:=cardvault.NewKeyRing(newKey,oldKey)
	if err!=nil {t.Fatal(err)}
	newID,err:=newRing.ActiveID()
	if err!=nil {t.Fatal(err)}
	pgExec(t,s,`UPDATE chezhi_card_recovery.policy SET active_key_id=$1 WHERE singleton`,newID[:])
	role:="recovery_"+randomToken()[:16]
	quoted:=pq.QuoteIdentifier(role)
	password:=randomToken()
	pgExec(t,s,"CREATE ROLE "+quoted+" LOGIN PASSWORD "+pq.QuoteLiteral(password))
	defer func(){
		pgExec(t,s,"DROP OWNED BY "+quoted)
		pgExec(t,s,"DROP ROLE "+quoted)
	}()
	for _,path:=range []string{"migration/postgres_runtime_grants.sql","migration/card-reveal/runtime-grants-candidate.sql"}{
		grants,err:=os.ReadFile(path)
		if err!=nil {t.Fatal(err)}
		pgExec(t,s,strings.ReplaceAll(string(grants),"chezhi_runtime",quoted))
	}
	u,err:=url.Parse(dsn)
	if err!=nil {t.Fatal(err)}
	u.User=url.UserPassword(role,password)
	p,err:=openPostgres(ctx,u.String())
	if err!=nil {t.Fatal("restricted connection failed",err)}
	defer p.db.Close()
	release,err:=p.attachDeployment(ctx,"test")
	if err!=nil {t.Fatal(err)}
	defer release()
	if p.serverReady(ctx) {t.Fatal("readiness accepted registered recovery schema without a vault")}
	c:=serverConfig{demo:true,secure:true,cardRecoveryMode:"development",cardRecoveryActive:newFile,cardRecoveryRetained:[]string{oldFile}}
	if err:=p.configureCardRecovery(ctx,serverConfig{demo:true});err==nil {t.Fatal("registered schema disabled")}
	bad:=c
	bad.cardRecoveryActive=oldFile
	bad.cardRecoveryRetained=nil
	if err:=p.configureCardRecovery(ctx,bad);err==nil {t.Fatal("wrong active key accepted")}
	bad=c
	bad.cardRecoveryRetained=nil
	if err:=p.configureCardRecovery(ctx,bad);err==nil {t.Fatal("missing historical key accepted")}
	pgExec(t,s,"GRANT UPDATE ON chezhi_card_recovery.policy TO "+quoted)
	if err:=p.configureCardRecovery(ctx,c);err==nil {t.Fatal("excessive privilege accepted")}
	pgExec(t,s,"REVOKE UPDATE ON chezhi_card_recovery.policy FROM "+quoted)
	pgExec(t,s,"GRANT SELECT ON chezhi_card_recovery.reveal_audit TO PUBLIC")
	if err:=p.configureCardRecovery(ctx,c);err==nil {t.Fatal("PUBLIC grant accepted")}
	pgExec(t,s,"REVOKE SELECT ON chezhi_card_recovery.reveal_audit FROM PUBLIC")
	if err:=p.configureCardRecovery(ctx,c);err!=nil {t.Fatal("valid restricted startup rejected",err)}
	if p.cardVault==nil {t.Fatal("vault not configured")}
	if !p.serverReady(ctx) {t.Fatal("valid configured recovery server not ready")}
	pgExec(t,s,`UPDATE chezhi_card_recovery.policy SET active_key_id=$1 WHERE singleton`,oldID[:])
	if p.serverReady(ctx) {t.Fatal("readiness accepted mismatched active key policy")}
	pgExec(t,s,`UPDATE chezhi_card_recovery.policy SET active_key_id=$1 WHERE singleton`,newID[:])
	if !p.serverReady(ctx) {t.Fatal("readiness did not recover after policy restoration")}
	// Use the real restricted connection for the issuance transaction.
	if keys,err:=(&Store{pg:p,now:s.now}).issue(30,1,0,"test","restricted-startup-issue","admin");err!=nil||len(keys)!=1 {t.Fatal("restricted issuance failed",err)}
	for _,q:=range []string{
		"UPDATE chezhi_card_recovery.policy SET active_key_id=active_key_id",
		"DELETE FROM chezhi_card_recovery.sealed",
		"SELECT * FROM chezhi_card_recovery.reveal_audit",
	}{
		if _,err:=p.db.Exec(q);err==nil {t.Fatal("restricted role allowed forbidden operation")}
	}
}
