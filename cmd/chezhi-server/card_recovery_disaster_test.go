package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	var finishLifecycle func()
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
	if online && os.Getenv("CHEZHI_TEST_PAIRED_TRANSFER")=="1" {
		// Exact source pair, real age export/receive, then restore from the
		// received bytes rather than the originals. The fixture identity
		// never leaves its protected temporary directory.
		dump,archive,finishLifecycle=exerciseDisasterTransfer(t,ctx,dir,src,dump,archive)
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
	if err:=target.pg.verifyRestoredArchive(ctx,dst,role,reloaded,wire);err==nil{t.Fatal("empty restored vault verified")}
	if err:=target.pg.restoreCardRecovery(ctx,dst,reloaded,wire);err!=nil {t.Fatal("joint recovery failed",err)}
	if err:=target.pg.verifyRestoredArchive(ctx,dst,role,reloaded,wire);err!=nil {t.Fatal("exact restored archive mismatch",err)}
	if err:=target.pg.verifyRestoredArchive(ctx,dst,role,reloaded,partialWire);err==nil {t.Fatal("different authenticated archive verified")}
	if err:=target.pg.verifyRestoredArchive(ctx,dst,role,wrong,wire);err==nil {t.Fatal("wrong-key verification passed")}
	if err:=target.pg.verifyRestoredArchive(ctx,dst,role,reloaded,[]byte("tampered"));err==nil {t.Fatal("tampered archive verified")}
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
	if err:=runtime.verifyRestoredArchive(ctx,dst,role,reloaded,wire);err==nil{t.Fatal("online restore verification accepted")}
	count(source,sourceCount)
	if finishLifecycle!=nil{finishLifecycle()}
}

func exerciseDisasterTransfer(t *testing.T,ctx context.Context,dir,db string,dump,archive []byte)([]byte,[]byte,func()){
	t.Helper()
	// Only enabled in native Linux PG18 CI with age and Python available.
	created:=time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	pairID:=created.Format("20060102T150405Z")+"-0123456789abcdef"
	root:=filepath.Join(dir,"pairs")
	out:=filepath.Join(dir,"out")
	received:=filepath.Join(dir,"received")
	keys:=filepath.Join(dir,"transfer-keys")
	pair:=filepath.Join(root,pairID)
	for _,p:=range []string{root,out,received,keys,pair}{if err:=os.Mkdir(p,0700);err!=nil{t.Fatal(err)}}
	write:=func(p string,b []byte){t.Helper();if err:=os.WriteFile(p,b,0600);err!=nil{t.Fatal(err)}}
	write(filepath.Join(root,".daily.lock"),[]byte{})
	write(filepath.Join(pair,"database.dump"),dump)
	write(filepath.Join(pair,"vault.archive"),archive)
	meta:=struct{
		Version int `json:"version"`
		ID string `json:"id"`
		Created string `json:"created_utc"`
		Database string `json:"database"`
		Files []map[string]any `json:"files"`
	}{1,pairID,created.Format(time.RFC3339),db,[]map[string]any{
		{"name":"database.dump","bytes":len(dump),"sha256":fmt.Sprintf("%x",sha256.Sum256(dump))},
		{"name":"vault.archive","bytes":len(archive),"sha256":fmt.Sprintf("%x",sha256.Sum256(archive))},
	}}
	raw,err:=json.Marshal(meta);if err!=nil{t.Fatal(err)}
	write(filepath.Join(pair,"manifest.json"),raw)
	digest:=fmt.Sprintf("%x",sha256.Sum256(raw))
	call:=func(name string,args ...string)[]byte{
		t.Helper()
		cmd:=exec.CommandContext(ctx,name,args...)
		output,err:=cmd.Output()
		if err!=nil{t.Fatalf("isolated transfer command %s failed: %v",name,err)}
		return output
	}
	identity:=filepath.Join(keys,"identity")
	call("age-keygen","-o",identity)
	if err:=os.Chmod(identity,0600);err!=nil{t.Fatal(err)}
	recipient:=strings.TrimSpace(string(call("age-keygen","-y",identity)))
	script:="migration/termux/paired-transfer.py"
	call("python3",script,"export",root,pairID,recipient,out,digest)
	wirePath:=filepath.Join(out,pairID+".pair.age")
	wire,err:=os.ReadFile(wirePath);if err!=nil{t.Fatal(err)}
	encryptedDigest:=fmt.Sprintf("%x",sha256.Sum256(wire))
	// Native pg_restore must come from the same PG18 service container.
	bin:=filepath.Join(dir,"transfer-bin")
	if err:=os.Mkdir(bin,0700);err!=nil{t.Fatal(err)}
	wrapper:=filepath.Join(bin,"pg_restore")
	body:=`#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  --list) exec docker exec -i -u postgres "$CHEZHI_TEST_POSTGRES_CONTAINER" pg_restore --list < "$2";;
  --exit-on-error) [ "$2" = -f ] && [ "$3" = /dev/null ]; exec docker exec -i -u postgres "$CHEZHI_TEST_POSTGRES_CONTAINER" pg_restore --exit-on-error -f /dev/null < "$4";;
  *) exit 1;;
esac
`
	if err:=os.WriteFile(wrapper,[]byte(body),0700);err!=nil{t.Fatal(err)}
	// Persist receiver custody first. Restore from its exact encrypted copy,
	// with the transport removed, rather than restoring the sender's output.
	custody:=filepath.Join(dir,"custody")
	queueDir:=filepath.Join(dir,"queue")
	for _,p:=range []string{custody,queueDir}{if err:=os.Mkdir(p,0700);err!=nil{t.Fatal(err)}}
	queueRaw,err:=json.Marshal(map[string]any{"schema":"chezhi.pair.sync-queue.v1","pairs":[]map[string]string{
		{"id":pairID,"manifest_sha256":digest,"ciphertext_sha256":encryptedDigest}}})
	if err!=nil{t.Fatal(err)}
	queuePath:=filepath.Join(queueDir,"jobs.json")
	write(queuePath,queueRaw)
	queueDigest:=fmt.Sprintf("%x",sha256.Sum256(queueRaw))
	syncPair:=func(want string){
		t.Helper()
		c:=exec.CommandContext(ctx,"python3","migration/termux/paired-sync.py",out,custody,identity,queuePath,queueDigest)
		c.Env=append(os.Environ(),"PATH="+bin+":"+os.Getenv("PATH"))
		result,err:=c.Output()
		if err!=nil||!bytes.Contains(result,[]byte(want)){t.Fatal("real pair custody sync failed",err)}
	}
	syncPair("copied_verified")
	if err:=os.Rename(wirePath,filepath.Join(dir,"transport-fixture-removed.age"));err!=nil{t.Fatal(err)}
	syncPair("already_verified")
	wirePath=filepath.Join(custody,pairID,pairID+".pair.age")
	cmd:=exec.CommandContext(ctx,"python3",script,"receive",wirePath,identity,received,pairID,encryptedDigest,digest)
	cmd.Env=append(os.Environ(),"PATH="+bin+":"+os.Getenv("PATH"))
	if err:=cmd.Run();err!=nil{t.Fatal("isolated transfer receive failed",err)}
	read:=func(name string)[]byte{t.Helper();data,err:=os.ReadFile(filepath.Join(received,pairID,name));if err!=nil{t.Fatal(err)};return data}
	gotDump,gotArchive:=read("database.dump"),read("vault.archive")
	if !bytes.Equal(gotDump,dump)||!bytes.Equal(gotArchive,archive)||!bytes.Equal(read("manifest.json"),raw){t.Fatal("received pair differs")}
	var finish func()
	if os.Getenv("CHEZHI_TEST_PAIRED_REHEARSAL")=="1"{
		report:=exerciseReceivedPairRehearsal(t,ctx,dir,received,pairID,digest)
		// Sign only after the caller has completed actual restored-runtime
		// authorization, device binding, revocation and owner reveal checks.
		finish=func(){
			t.Helper()
			reportDir:=filepath.Join(dir,"real-rehearsal-report")
			if err:=os.Mkdir(reportDir,0700);err!=nil{t.Fatal(err)}
			reportPath:=filepath.Join(reportDir,"report.json")
			write(reportPath,report)
			c:=exec.CommandContext(ctx,"python3","migration/termux/test-paired-lifecycle.py",root,wirePath,identity,reportPath,pairID,db,digest,encryptedDigest)
			c.Env=append(os.Environ(),"PATH="+bin+":"+os.Getenv("PATH"))
			result,err:=c.Output()
			if err!=nil||!bytes.Contains(result,[]byte("PASS PAIRED_LIFECYCLE")){t.Fatal("real pair lifecycle receipt/status failed",err)}
			t.Log("PASS PAIRED_LIFECYCLE real synced pair, actual native rehearsal report, restored authorization/reveal, signed fixture review, status projection")
		}
	}
	t.Log("PASS PAIRED_TRANSFER_TO_RESTORE exact independently received bytes selected")
	return gotDump,gotArchive,finish
}

func exerciseReceivedPairRehearsal(t *testing.T,ctx context.Context,dir,received,pairID,digest string)[]byte{
	t.Helper()
	repo,err:=os.Getwd();if err!=nil{t.Fatal(err)}
	binary:=filepath.Join(repo,"bin","chezhi-license")
	b,err:=os.ReadFile(binary);if err!=nil{t.Fatal(err)}
	binDigest:=fmt.Sprintf("%x",sha256.Sum256(b))
	docker:=func(args ...string)[]byte{
		t.Helper()
		cmd:=exec.CommandContext(ctx,"docker",args...)
		out,err:=cmd.Output()
		if err!=nil{
			// Only surface fixed diagnostic codes; never raw native stderr.
			if exit,ok:=err.(*exec.ExitError);ok{
				for _,line:=range strings.Split(string(exit.Stderr),"\n"){
					for _,stage:=range []string{"preflight_or_cleanup","copy_verified_pair","native_tool_versions","initdb","private_socket_start","native_toc","ordinary_restore","ordinary_expected_sql","ordinary_actual_sql","ordinary_expected_parse","ordinary_actual_parse","ordinary_table_inventory","ordinary_row_equality","ordinary_sequence_equality","deployment_rebind","runtime_grants","migrator_catalog","vault_restore","vault_compare","maintenance_status","runtime_catalog"}{
						if line=="PAIR_REHEARSAL_HOLD stage="+stage{t.Log(line)}
					}
				}
			}
			t.Fatalf("isolated rehearsal fixture command %s failed: %v",args[0],err)
		}
		return out
	}
	container:=strings.TrimSpace(string(docker("run","-d","--network","none","--entrypoint","sleep","--mount","type=bind,source="+repo+",target=/repo,readonly","chezhi-pg18-offline-fixture:ci","600")))
	defer func(){if err:=exec.Command("docker","rm","-f",container).Run();err!=nil{t.Error("isolated rehearsal container cleanup failed")}}()
	docker("exec","-u","0",container,"mkdir","-m","700","/tmp/m14-fixture")
	docker("exec","-u","0",container,"mkdir","-m","700","/tmp/m14-fixture/keys","/tmp/m14-fixture/scratch")
	docker("cp",received,container+":/tmp/m14-fixture/received")
	docker("cp",filepath.Join(dir,"active"),container+":/tmp/m14-fixture/keys/active")
	docker("cp",binary,container+":/tmp/m14-fixture/server")
	docker("exec","-u","0",container,"chown","-R","postgres:postgres","/tmp/m14-fixture")
	docker("exec","-u","0",container,"chmod","700","/tmp/m14-fixture/server")
	args:=[]string{"exec","-u","postgres",container,"python3","/repo/migration/termux/paired-restore.py","/tmp/m14-fixture/received",pairID,digest,"/tmp/m14-fixture/keys","/tmp/m14-fixture/server",binDigest,"/tmp/m14-fixture/scratch","test"}
	bad:=append([]string(nil),args...)
	bad[8]=strings.Repeat("0",64)
	if err:=exec.CommandContext(ctx,"docker",bad...).Run();err==nil{t.Fatal("wrong manifest accepted by isolated rehearsal")}
	out:=docker(args...)
	var evidence struct{
		PairID string `json:"pair_id"`
		Manifest string `json:"manifest_sha256"`
		Full bool `json:"full_recovery_receipt"`
		Delete bool `json:"deletion_authorized"`
		Checks map[string]bool `json:"checks"`
		Pending []string `json:"pending"`
	}
	if json.Unmarshal(out,&evidence)!=nil||evidence.PairID!=pairID||evidence.Manifest!=digest||evidence.Full||evidence.Delete||len(evidence.Checks)!=5||len(evidence.Pending)!=4{t.Fatal("invalid rehearsal evidence")}
	for _,ok:=range evidence.Checks{if !ok{t.Fatal("rehearsal check failed")}}
	if out:=docker("exec","-u","postgres",container,"ls","-A","/tmp/m14-fixture/scratch");len(bytes.TrimSpace(out))!=0{t.Fatal("rehearsal scratch was not cleaned")}
	t.Log("PASS PAIRED_REHEARSAL actual fresh PG18 private socket cluster, ordinary data and sequences, vault and runtime grants")
	return out
}
