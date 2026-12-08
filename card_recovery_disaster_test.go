package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"github.com/lib/pq"
)

// Use native tools from the same isolated PostgreSQL service container.
// Never run this fixture against an arbitrary external or production server.
func TestPostgresCardRecoveryDisasterRestore(t *testing.T) {
	t.Run("offline",func(t *testing.T){ exerciseCardRecoveryDisasterRestore(t,false) })
	t.Run("online_shared_snapshot",func(t *testing.T){ exerciseCardRecoveryDisasterRestore(t,true) })
}

func exerciseCardRecoveryDisasterRestore(t *testing.T, online bool) {
	container := os.Getenv("CHEZHI_TEST_POSTGRES_CONTAINER")
	if container == "" {
		t.Skip("native isolated PostgreSQL container required")
	}
	source, _ := postgresFixture(t)
	target, targetDSN := postgresFixture(t)
	ctx := context.Background()
	pgInitialize(t, source)
	var src, dst string
	if err := source.pg.db.QueryRow("SELECT current_database()").Scan(&src); err != nil { t.Fatal(err) }
	if err := target.pg.db.QueryRow("SELECT current_database()").Scan(&dst); err != nil { t.Fatal(err) }
	if src==dst || !strings.HasPrefix(src,"chezhi_test_") || !strings.HasPrefix(dst,"chezhi_test_") { t.Fatal("invalid isolated database names") }
	if err:=source.pg.offlineSecurity(ctx,src,"test");err!=nil {t.Fatal(err)}
	if err:=source.pg.initializeOwner(ctx,"isolated disaster recovery owner password");err!=nil {t.Fatal(err)}
	legacy,err:=source.issue(30,1,0,"test","disaster-legacy","admin")
	if err!=nil||len(legacy)!=1 {t.Fatal("legacy issue failed",err)}

	dir:=t.TempDir()
	keyFile:=filepath.Join(dir,"active")
	key:=bytes.Repeat([]byte{21},32)
	if err:=os.WriteFile(keyFile,key,0600);err!=nil {t.Fatal(err)}
	ring,err:=loadCardRecoveryKeyRing(keyFile)
	if err!=nil {t.Fatal(err)}
	role:="recovery_dr_"+randomToken()[:16]
	q:=pq.QuoteIdentifier(role)
	password:=randomToken()
	pgExec(t,source,"CREATE ROLE "+q+" LOGIN PASSWORD "+pq.QuoteLiteral(password))
	defer func(){
		pgExec(t,target,"DROP OWNED BY "+q)
		pgExec(t,source,"DROP OWNED BY "+q)
		pgExec(t,source,"DROP ROLE "+q)
	}()
	grant:=func(s *Store,path string){
		t.Helper()
		b,err:=os.ReadFile(path);if err!=nil {t.Fatal(err)}
		pgExec(t,s,strings.ReplaceAll(string(b),"chezhi_runtime",q))
	}
	grant(source,"migration/postgres_runtime_grants.sql")
	if err:=source.pg.migrateCardRecovery(ctx,src,role,ring);err!=nil {t.Fatal(err)}
	var ns []byte
	if err:=source.pg.db.QueryRow("SELECT namespace FROM chezhi_card_recovery.policy").Scan(&ns);err!=nil {t.Fatal(err)}
	adapter:=&cardRecoveryStore{vault:ring}
	copy(adapter.namespace[:],ns)
	source.pg.cardVault=adapter
	keys,err:=source.issue(30,2,0,"test","disaster-sealed","admin")
	if err!=nil||len(keys)!=2 {t.Fatal("sealed issue failed",err)}
	if got,err:=source.validate(legacy[0],"legacy-device");err!=nil||!got.Valid {t.Fatal("legacy validation failed",err)}
	if got,err:=source.validate(keys[0],"bound-device");err!=nil||!got.Valid {t.Fatal("sealed validation failed",err)}
	if err:=source.change(license.HashKey(keys[1])[:24],"revoke");err!=nil {t.Fatal(err)}
	docker:=func(input []byte,args ...string) []byte {
		t.Helper()
		cmd:=exec.CommandContext(ctx,"docker",append([]string{"exec","-i","-u","postgres",container},args...)...)
		cmd.Stdin=bytes.NewReader(input)
		out,err:=cmd.Output()
		if err!=nil {t.Fatalf("native PostgreSQL %s failed: %v",args[0],err)}
		return out
	}
	var archive,dump []byte
	sourceCount:=2
	dumpArgs:=[]string{"pg_dump","-U","postgres","-d",src,"-Fc","--no-owner","--no-acl","--exclude-table-data=chezhi_card_recovery.sealed"}
	if online {
		// Maintain the real shared deployment lease while issuing a card
		// between snapshot export and the native pg_dump import.
		release,err:=source.pg.attachDeployment(ctx,"test")
		if err!=nil {t.Fatal(err)}
		defer release()
		archive,err=source.pg.exportPairedSnapshot(ctx,src,"test",ring,func(_ context.Context,snapshot string) error {
			added,err:=source.issue(30,1,0,"test","after-backup-snapshot","admin")
			if err!=nil||len(added)!=1 {t.Fatal("live issuance during snapshot",err)}
			sourceCount++
			dump=docker(nil,append(dumpArgs,"--snapshot="+snapshot)...)
			return nil
		})
		if err!=nil {t.Fatal("online paired snapshot failed",err)}
	} else {
		archive,err=source.pg.exportCardRecovery(ctx,src,ring)
		if err!=nil {t.Fatal(err)}
		dump=docker(nil,dumpArgs...)
	}
	archivePath:=filepath.Join(dir,"vault.archive")
	if err:=writeRecoveryArchive(archivePath,archive);err!=nil {t.Fatal(err)}
	digest:=sha256.Sum256(archive)
	toc:=docker(dump,"pg_restore","--list")
	if bytes.Contains(toc,[]byte("TABLE DATA chezhi_card_recovery sealed ")) {t.Fatal("ordinary archive includes sealed records")}
	docker(dump,"pg_restore","-U","postgres","-d",dst,"--exit-on-error","--single-transaction","--no-owner","--no-acl")
	count:=func(s *Store,want int){
		t.Helper()
		var n int
		if err:=s.pg.db.QueryRow("SELECT count(*) FROM chezhi_card_recovery.sealed").Scan(&n);err!=nil||n!=want {t.Fatal("unexpected sealed count",n,err)}
	}
	count(source,sourceCount);count(target,0)
	var restoredCards int
	if err:=target.pg.db.QueryRow("SELECT count(*) FROM public.chezhi_cards").Scan(&restoredCards);err!=nil||restoredCards!=3 {t.Fatal("snapshot card count",restoredCards,err)}
	if err:=target.pg.restoreCardRecovery(ctx,dst,ring,archive);err==nil {t.Fatal("unrecovered deployment accepted archive")}
	if err:=target.pg.offlineSecurity(ctx,dst,"");err!=nil {t.Fatal("restored deployment recovery failed",err)}
	grant(target,"migration/postgres_runtime_grants.sql")
	grant(target,"migration/card-reveal/runtime-grants-candidate.sql")
	if err:=target.pg.verifyDatabase(ctx,"--migrator");err!=nil {t.Fatal("restored V12 catalog invalid",err)}
	// Reload from a distinct protected file, not the source in-memory ring.
	restoredKey:=filepath.Join(dir,"restored-active")
	if err:=os.WriteFile(restoredKey,key,0600);err!=nil {t.Fatal(err)}
	reloaded,err:=loadCardRecoveryKeyRing(restoredKey)
	if err!=nil {t.Fatal(err)}
	wire,err:=readRecoveryArchive(archivePath,hex.EncodeToString(digest[:]))
	if err!=nil {t.Fatal(err)}
	wrong,err:=cardvault.NewKeyRing(bytes.Repeat([]byte{22},32))
	if err!=nil {t.Fatal(err)}
	if err:=target.pg.restoreCardRecovery(ctx,dst,wrong,wire);err==nil {t.Fatal("wrong key restored")}
	count(target,0)
	if got,err:=target.pg.cardRecoveryMaintenanceStatus(ctx,dst,role,"test",reloaded);err==nil||got!="" {t.Fatal("missing vault accepted by maintenance")}
	if _,err:=target.pg.exportCardRecovery(ctx,dst,reloaded);err==nil {t.Fatal("missing vault exported")}
	// A valid encrypted archive containing only a subset must also fail.
	payload,err:=reloaded.OpenArchive(wire)
	if err!=nil {t.Fatal(err)}
	var partial recoveryArchive
	if err:=json.Unmarshal(payload,&partial);err!=nil {t.Fatal(err)}
	partial.Rows=partial.Rows[:1]
	partialPayload,err:=json.Marshal(partial)
	if err!=nil {t.Fatal(err)}
	partialWire,err:=reloaded.SealArchive(partialPayload)
	if err!=nil {t.Fatal(err)}
	if err:=target.pg.restoreCardRecovery(ctx,dst,reloaded,partialWire);err==nil {t.Fatal("authenticated incomplete archive restored")}
	count(target,0)
	if err:=target.pg.restoreCardRecovery(ctx,dst,reloaded,wire);err!=nil {t.Fatal("joint recovery failed",err)}
	count(target,2)
	if got,err:=target.pg.cardRecoveryMaintenanceStatus(ctx,dst,role,"test",reloaded);err!=nil||got!=recoveryStatusV12 {t.Fatal("complete vault not classified",got,err)}
	// Simulate loss of one record after a restore. Maintenance and export
	// must refuse; restore the saved row only through this isolated fixture.
	id:=license.HashKey(keys[0])[:24]
	// Use a regular isolated fixture table because pool connections may differ.
	pgExec(t,target,"CREATE TABLE public.dr_lost_sealed AS SELECT * FROM chezhi_card_recovery.sealed WHERE card_id=$1",id)
	pgExec(t,target,"DELETE FROM chezhi_card_recovery.sealed WHERE card_id=$1",id)
	if _,err:=target.pg.exportCardRecovery(ctx,dst,reloaded);err==nil {t.Fatal("partial vault exported")}
	if got,err:=target.pg.cardRecoveryMaintenanceStatus(ctx,dst,role,"test",reloaded);err==nil||got!="" {t.Fatal("partial vault classified")}
	pgExec(t,target,"INSERT INTO chezhi_card_recovery.sealed SELECT * FROM public.dr_lost_sealed; DROP TABLE public.dr_lost_sealed")
	count(target,2)
	u,err:=url.Parse(targetDSN)
	if err!=nil {t.Fatal(err)}
	u.User=url.UserPassword(role,password)
	runtime,err:=openPostgres(ctx,u.String())
	if err!=nil {t.Fatal(err)}
	defer runtime.db.Close()
	release,err:=runtime.attachDeployment(ctx,"test")
	if err!=nil {t.Fatal(err)}
	defer release()
	cfg:=serverConfig{demo:true,secure:true,cardRecoveryMode:"development",cardRecoveryActive:restoredKey}
	if err:=runtime.configureCardRecovery(ctx,cfg);err!=nil {t.Fatal("restored vault startup failed",err)}
	if !runtime.serverReady(ctx) {t.Fatal("restored service not ready")}
	s:=&Store{pg:runtime,now:source.now}
	for _,tc:=range []struct{raw,device string;valid bool}{
		{legacy[0],"legacy-device",true},{keys[0],"bound-device",true},{keys[0],"other-device",false},{keys[1],"revoked-device",false},
	}{
		if got,err:=s.validate(tc.raw,tc.device);err!=nil||got.Valid!=tc.valid {t.Fatal("restored authorization mismatch",err)}
	}
	// An owner session in the restored DB must be freshly created and audited.
	g:=newAdminGateway(Web{s,"","fixture-root","fixture.invalid"})
	if g.loadErr!=nil {t.Fatal(g.loadErr)}
	token:=randomToken()
	if err:=runtime.createSharedSession(ctx,"",token,"admin","owner",g.revisions["admin"]);err!=nil {t.Fatal(err)}
	owner,err:=runtime.sharedSession(ctx,token)
	if err!=nil {t.Fatal(err)}
	_ = owner
	var revision int64
	if err:=target.pg.db.QueryRow("SELECT accounts_revision FROM chezhi_config WHERE singleton").Scan(&revision);err!=nil {t.Fatal(err)}
	// Use the gateway's normal authenticated HTTP boundary in the companion
	// test; here resolve the stored session digest via the trusted fixture DB.
	var sessionDigest string
	if err:=target.pg.db.QueryRow("SELECT token_digest FROM chezhi_sessions WHERE principal='admin'").Scan(&sessionDigest);err!=nil {t.Fatal(err)}
	ownerCtx:=context.WithValue(context.WithValue(ctx,accountRevisionKey{},revision),sharedSessionKey{},sessionDigest)
	for _,raw:=range keys{
		if got,err:=runtime.revealCard(ownerCtx,license.HashKey(raw)[:24]);err!=nil||got!=raw {t.Fatal("restored card reveal failed",err)}
	}
	if got,err:=runtime.revealCard(ownerCtx,license.HashKey(legacy[0])[:24]);err==nil||got!="" {t.Fatal("historical plaintext fabricated")}
	var audits int
	if err:=target.pg.db.QueryRow("SELECT count(*) FROM chezhi_card_recovery.reveal_audit").Scan(&audits);err!=nil||audits!=2 {t.Fatal("restored reveal audit mismatch",err)}
	count(source,sourceCount)
}
