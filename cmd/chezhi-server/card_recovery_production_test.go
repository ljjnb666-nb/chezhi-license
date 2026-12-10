package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/license"
	"github.com/lib/pq"
)

// This disposable CI database exercises the server-mode configuration;
// no real production connection or external listener is used.
func TestPostgresCardRecoveryProductionCandidate(t *testing.T) {
	if runtime.GOOS=="windows" {t.Skip("fixture uses POSIX private files")}
	source,dsn:=postgresFixture(t)
	pgInitialize(t,source)
	ctx:=context.Background()
	var name string
	if err:=source.pg.db.QueryRow("SELECT current_database()").Scan(&name);err!=nil {t.Fatal(err)}
	if !strings.HasPrefix(name,"chezhi_test_") {t.Fatal("not an isolated database")}
	if err:=source.pg.offlineSecurity(ctx,name,"server");err!=nil {t.Fatal(err)}
	if err:=source.pg.initializeOwner(ctx,"isolated production mode candidate password");err!=nil {t.Fatal(err)}
	path:=filepath.Join(t.TempDir(),"active")
	if err:=os.WriteFile(path,bytes.Repeat([]byte{31},32),0600);err!=nil {t.Fatal(err)}
	ring,err:=loadCardRecoveryKeyRing(path)
	if err!=nil {t.Fatal(err)}
	role:="recovery_prod_"+randomToken()[:16]
	q:=pq.QuoteIdentifier(role)
	password:=randomToken()
	pgExec(t,source,"CREATE ROLE "+q+" LOGIN PASSWORD "+pq.QuoteLiteral(password))
	defer func(){pgExec(t,source,"DROP OWNED BY "+q);pgExec(t,source,"DROP ROLE "+q)}()
	grants,err:=os.ReadFile("migration/postgres_runtime_grants.sql")
	if err!=nil {t.Fatal(err)}
	pgExec(t,source,strings.ReplaceAll(string(grants),"chezhi_runtime",q))
	if err:=source.pg.migrateCardRecovery(ctx,name,role,ring);err==nil {t.Fatal("test migration accepted server database")}
	if err:=source.pg.migrateCardRecoveryMode(ctx,name,role,ring,"server");err!=nil {t.Fatal("explicit production migration failed",err)}
	u,err:=url.Parse(dsn)
	if err!=nil {t.Fatal(err)}
	u.User=url.UserPassword(role,password)
	p,err:=openPostgres(ctx,u.String())
	if err!=nil {t.Fatal(err)}
	defer p.db.Close()
	release,err:=p.attachDeployment(ctx,"server")
	if err!=nil {t.Fatal(err)}
	defer release()
	if err:=p.configureCardRecovery(ctx,serverConfig{secure:true});err==nil {t.Fatal("registered vault started without key configuration")}
	if err:=p.configureCardRecovery(ctx,serverConfig{secure:true,cardRecoveryMode:"development",cardRecoveryActive:path});err==nil {t.Fatal("development configuration accepted on server")}
	const host="fixture.invalid"
	const origin="https://fixture.invalid"
	cfg:=&serverConfig{secure:true,cardRecoveryMode:"production",cardRecoveryActive:path,host:host,origin:origin,csrf:strings.Repeat("a",64)}
	if err:=p.configureCardRecovery(ctx,*cfg);err!=nil {t.Fatal("production candidate startup failed",err)}
	if !p.serverReady(ctx) {t.Fatal("production candidate not ready")}
	s:=&Store{pg:p,now:source.now}
	keys,err:=s.issue(30,1,0,"test","production-candidate","admin")
	if err!=nil||len(keys)!=1 {t.Fatal("restricted issuance failed",err)}
	g:=newAdminGateway(Web{s,"","fixture-root",host})
	if g.loadErr!=nil {t.Fatal(g.loadErr)}
	token:=randomToken()
	if err:=p.createSharedSession(ctx,"",token,"admin","owner",g.revisions["admin"]);err!=nil {t.Fatal(err)}
	owner,err:=p.sharedSession(ctx,token)
	if err!=nil {t.Fatal(err)}
	form:=url.Values{"csrf":{owner.csrf},"card_id":{license.HashKey(keys[0])[:24]},"confirmed":{"yes"}}
	call:=func(method,query,from string)*httptest.ResponseRecorder{
		r:=httptest.NewRequest(method,origin+"/?"+query,strings.NewReader(form.Encode()))
		r.Header.Set("Origin",from)
		r.Header.Set("Content-Type","application/x-www-form-urlencoded")
		r.Header.Set("Accept","application/json")
		r.AddCookie(&http.Cookie{Name:"__Host-"+sessionCookie,Value:token})
		r=r.WithContext(context.WithValue(r.Context(),serverRequestKey{},serverRequest{config:cfg,secure:true}))
		w:=httptest.NewRecorder()
		g.ServeHTTP(w,r)
		return w
	}
	if w:=call("GET","view=cards&q=production-candidate",origin);w.Code!=200||strings.Contains(w.Body.String(),keys[0])||!strings.Contains(w.Body.String(),"查看完整卡密"){t.Fatal("production list invalid",w.Code)}
	if w:=call("POST",cardRecoveryViewQuery,"https://foreign.invalid");w.Code!=403||strings.Contains(w.Body.String(),keys[0]){t.Fatal("cross-origin reveal accepted",w.Code)}
	w:=call("POST",cardRecoveryViewQuery,origin)
	var body map[string]string
	if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&body)!=nil||body["card"]!=keys[0]||w.Header().Get("Cache-Control")!="no-store" {t.Fatal("production reveal failed",w.Code)}
	var audit int
	if err:=source.pg.db.QueryRow("SELECT count(*) FROM chezhi_card_recovery.reveal_audit").Scan(&audit);err!=nil||audit!=1 {t.Fatal("audit mismatch",err)}
	archiveCtx:=context.WithValue(ctx,recoveryArchiveModeKey{},"server")
	if _,err:=source.pg.exportCardRecovery(archiveCtx,name,ring);err==nil {t.Fatal("online archive accepted")}
	release()
	if _,err:=source.pg.exportCardRecovery(ctx,name,ring);err==nil {t.Fatal("test archive accepted server database")}
	if wire,err:=source.pg.exportCardRecovery(archiveCtx,name,ring);err!=nil||len(wire)==0 {t.Fatal("explicit offline archive failed",err)}
	if err:=source.pg.offlineSecurity(ctx,name,"test");err==nil {t.Fatal("production vault mode change accepted")}
}
