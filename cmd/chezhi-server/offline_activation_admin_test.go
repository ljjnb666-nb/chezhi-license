package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
	"github.com/lib/pq"
)

func TestOfflineActivationPage(t *testing.T) {
	var page bytes.Buffer
	data := struct { CSRF string; Preview *offlinePreview; Production bool }{"fixture-csrf",nil,true}
	if err := offlineActivationPage.Execute(&page,data); err != nil { t.Fatal(err) }
	for _, marker := range []string{"/admin-ui.js", "offline-preview-form", "offline-file", "offline-drop", "name=\"request\"", "name=\"card_id\"", "id=\"admin-navigation\"", "class=\"oa-grid\"", "class=\"oa-steps\""} {
		if !strings.Contains(page.String(),marker) { t.Fatal("missing preview UI",marker) }
	}
	if path := os.Getenv("CHEZHI_OFFLINE_BROWSER_FIXTURE"); path != "" {
		if err := os.WriteFile(path,page.Bytes(),0600); err != nil { t.Fatal(err) }
	}
}

func TestOfflinePreviewTicketBinding(t *testing.T) {
	now:=time.Unix(1800000000,0)
	secret,session,card:=strings.Repeat("a",64),strings.Repeat("b",64),strings.Repeat("c",24)
	raw:=[]byte("signed fixture request")
	ticket:=offlinePreviewTicket(secret,session,card,2,raw,now)
	if !validOfflinePreviewTicket(ticket,secret,session,card,2,raw,now){t.Fatal("valid ticket refused")}
	for _,tc:=range []struct{secret,session,card string;epoch uint64;raw []byte;at time.Time}{
		{strings.Repeat("d",64),session,card,2,raw,now},
		{secret,strings.Repeat("e",64),card,2,raw,now},
		{secret,session,strings.Repeat("f",24),2,raw,now},
		{secret,session,card,3,raw,now},
		{secret,session,card,2,[]byte("other request"),now},
		{secret,session,card,2,raw,now.Add(5*time.Minute)},
		{secret,session,card,2,raw,now.Add(-time.Second)},
	}{
		if validOfflinePreviewTicket(ticket,tc.secret,tc.session,tc.card,tc.epoch,tc.raw,tc.at){t.Fatal("modified ticket context accepted")}
	}
}

func TestPostgresOfflineActivationAdminDownload(t *testing.T){
	store,dsn:=postgresFixture(t)
	pgInitialize(t,store)
	ctx:=context.Background()
	const password="isolated offline admin test password"
	if err:=store.pg.initializeOwner(ctx,password);err!=nil{t.Fatal(err)}
	var dbname string
	if err:=store.pg.db.QueryRow("SELECT current_database()").Scan(&dbname);err!=nil{t.Fatal(err)}
	pub,private,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	if err:=store.pg.setSigningPolicy(ctx,dbname,"none",hex.EncodeToString(pub));err!=nil{t.Fatal(err)}
	policy,err:=readSigningPolicy(ctx,store.pg.db)
	if err!=nil || policy==nil{t.Fatal("policy",err)}
	keys,err:=store.issue(7,2,100,"test","offline-admin-fixture")
	if err!=nil || len(keys)!=2{t.Fatal("cards",err)}
	cardID:=license.HashKey(keys[0])[:24]
	otherID:=license.HashKey(keys[1])[:24]
	device,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err!=nil{t.Fatal(err)}
	raw,nonce,err:=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil{t.Fatal(err)}

	const host="fixture.invalid"
	const origin="https://fixture.invalid"
	config:=&serverConfig{secure:true,host:host,origin:origin,csrf:strings.Repeat("a",64),signer:&serverSigner{policy:*policy,private:private}}
	g:=newAdminGateway(Web{store,"","fixture-root",host})
	if g.loadErr!=nil{t.Fatal(g.loadErr)}
	token:=randomToken()
	openSession:=func(){
		t.Helper()
		if err:=store.pg.createSharedSession(ctx,"",token,"admin","owner",g.revisions["admin"]);err!=nil{t.Fatal(err)}
	}
	openSession()
	owner,err:=store.pg.sharedSession(ctx,token)
	if err!=nil{t.Fatal(err)}
	form:=url.Values{"action":{"preview"},"csrf":{owner.csrf},"card_id":{cardID},"request":{hex.EncodeToString(raw)}}
	call:=func(method string,values url.Values,withCookie bool,requestOrigin string)*httptest.ResponseRecorder{
		t.Helper()
		r:=httptest.NewRequest(method,origin+"/?"+offlineViewQuery,strings.NewReader(values.Encode()))
		r.Header.Set("Origin",requestOrigin)
		r.Header.Set("Content-Type","application/x-www-form-urlencoded")
		if withCookie{r.AddCookie(&http.Cookie{Name:"__Host-"+sessionCookie,Value:token})}
		r=r.WithContext(context.WithValue(r.Context(),serverRequestKey{},serverRequest{config:config,secure:true}))
		w:=httptest.NewRecorder()
		g.ServeHTTP(w,r)
		return w
	}
	config.offlineActivation=""
	if w:=call("GET",nil,true,origin);w.Code!=404{t.Fatalf("default-off: %d",w.Code)}
	config.offlineActivation="development"
	config.demo=true
	if w:=call("GET",nil,true,origin);w.Code!=503{t.Fatalf("non-test database: %d",w.Code)}
	if err:=store.pg.offlineSecurity(ctx,dbname,"test");err!=nil{t.Fatal(err)}
	openSession()
	config.offlineActivation="production"
	if w:=call("GET",nil,true,origin);w.Code!=503{t.Fatalf("production flag on test deployment: %d",w.Code)}
	config.offlineActivation="development"
	if w:=call("GET",nil,false,origin);w.Code!=401{t.Fatalf("anonymous access: %d",w.Code)}
	if w:=call("GET",nil,true,origin);w.Code!=200 || !strings.Contains(w.Body.String(),"离线授权签发") || !strings.Contains(w.Header().Get("Content-Security-Policy"),"script-src 'self'"){t.Fatalf("owner page: %d",w.Code)}
	// The card list exposes the selection shortcut only in the enabled owner view.
	listReq:=httptest.NewRequest("GET",origin+"/?view=cards&q=offline-admin-fixture",nil)
	listReq.AddCookie(&http.Cookie{Name:"__Host-"+sessionCookie,Value:token})
	listReq=listReq.WithContext(context.WithValue(listReq.Context(),serverRequestKey{},serverRequest{config:config,secure:true}))
	list:=httptest.NewRecorder()
	g.ServeHTTP(list,listReq)
	if list.Code!=200 || !strings.Contains(list.Body.String(),"#card="+cardID){t.Fatalf("offline card selection: %d",list.Code)}
	if w:=call("POST",form,true,"https://foreign.invalid");w.Code!=403{t.Fatalf("foreign origin: %d",w.Code)}
	form.Set("csrf","wrong")
	if w:=call("POST",form,true,origin);w.Code!=403{t.Fatalf("CSRF: %d",w.Code)}
	form.Set("csrf",owner.csrf)
	w:=call("POST",form,true,origin)
	if w.Code!=200 || !strings.Contains(w.Body.String(),"签发并下载授权文件"){t.Fatalf("preview: %d",w.Code)}
	match:=regexp.MustCompile(`name="ticket" value="([0-9]+\.[0-9a-f]+)"`).FindStringSubmatch(w.Body.String())
	if len(match)!=2{t.Fatal("missing preview ticket")}
	for _,c:=range pgSnapshot(t,store).Cards{if c.Activated!=nil{t.Fatal("preview activated a card")}}
	form.Set("action","issue");form.Set("epoch","1");form.Set("ticket",match[1]);form.Set("current_password",password);form.Set("confirmed","yes")
	form.Set("card_id",otherID)
	if w:=call("POST",form,true,origin);w.Code!=409{t.Fatalf("changed card: %d",w.Code)}
	form.Set("card_id",cardID)
	form.Set("current_password","wrong")
	if w:=call("POST",form,true,origin);w.Code!=403{t.Fatalf("wrong password: %d",w.Code)}
	form.Set("current_password",password)
	w=call("POST",form,true,origin)
	if w.Code!=200 || w.Header().Get("Content-Type")!="application/octet-stream" ||
		!strings.Contains(w.Header().Get("Content-Disposition"),".czlicense") || w.Header().Get("Cache-Control")!="no-store"{
		t.Fatalf("grant download: %d",w.Code)
	}
	var id proof.LicenseID
	idBytes,_:=hex.DecodeString(cardID);copy(id[:],idBytes)
	grant,err:=sdk.CheckOfflineGrant(sdk.Config{Deployment:policy.scope.Deployment,TrustedKey:pub},w.Body.Bytes(),id,nonce,2,device,time.Now())
	if err!=nil || grant.License!=id{t.Fatal("downloaded grant verification",err)}
	if w:=call("POST",form,true,origin);w.Code!=409{t.Fatalf("replayed issue: %d",w.Code)}
	var count int
	if err:=store.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&count);err!=nil || count!=1{t.Fatal("issuance count",count,err)}
	if err:=store.pg.revokeSharedSession(ctx,token,"admin",false);err!=nil{t.Fatal(err)}
	if w:=call("POST",form,true,origin);w.Code!=401{t.Fatalf("revoked session: %d",w.Code)}

	// Exercise the production-mode handler only in this randomly created
	// fixture DB, using a real restricted role and an active deployment lease.
	if err:=store.pg.offlineSecurity(ctx,dbname,"server");err!=nil{t.Fatal(err)}
	role:="offline_fixture_"+randomToken()[:16]
	roleSecret:=randomToken()
	pgExec(t,store,"CREATE ROLE "+pq.QuoteIdentifier(role)+" LOGIN PASSWORD "+pq.QuoteLiteral(roleSecret))
	t.Cleanup(func(){
		if _,err:=store.pg.db.Exec("DROP OWNED BY "+pq.QuoteIdentifier(role));err!=nil{t.Error("fixture grant cleanup failed",err)}
		if _,err:=store.pg.db.Exec("DROP ROLE "+pq.QuoteIdentifier(role));err!=nil{t.Error("fixture role cleanup failed",err)}
	})
	grants,err:=os.ReadFile("migration/postgres_runtime_grants.sql")
	if err!=nil{t.Fatal(err)}
	pgExec(t,store,strings.ReplaceAll(string(grants),"chezhi_runtime",role))
	u,err:=url.Parse(dsn)
	if err!=nil{t.Fatal(err)}
	u.User=url.UserPassword(role,roleSecret)
	runtime,err:=openPostgres(ctx,u.String())
	if err!=nil{t.Fatal(err)}
	defer runtime.db.Close()
	release,err:=runtime.attachDeployment(ctx,"server")
	if err!=nil{t.Fatal(err)}
	defer release()
	if err:=runtime.verifyDatabase(ctx,"--runtime");err!=nil{t.Fatal("production fixture preflight",err)}
	g=newAdminGateway(Web{&Store{pg:runtime,now:time.Now},"","fixture-root",host})
	if g.loadErr!=nil{t.Fatal(g.loadErr)}
	token=randomToken()
	if err:=runtime.createSharedSession(ctx,"",token,"admin","owner",g.revisions["admin"]);err!=nil{t.Fatal(err)}
	owner,err=runtime.sharedSession(ctx,token)
	if err!=nil{t.Fatal(err)}
	config.demo=false
	config.offlineActivation="development"
	if w:=call("GET",nil,true,origin);w.Code!=503{t.Fatalf("development flag on server deployment: %d",w.Code)}
	config.offlineActivation="production"
	if w:=call("GET",nil,true,origin);w.Code!=200||!strings.Contains(w.Body.String(),"正式授权入口"){t.Fatalf("production page: %d",w.Code)}
	pgExec(t,store,"GRANT SELECT ON chezhi_offline_activation.issuance TO PUBLIC")
	if w:=call("GET",nil,true,origin);w.Code!=503{t.Fatalf("PUBLIC grant accepted: %d",w.Code)}
	pgExec(t,store,"REVOKE SELECT ON chezhi_offline_activation.issuance FROM PUBLIC")
	raw,nonce,err=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil{t.Fatal(err)}
	form=url.Values{"action":{"preview"},"csrf":{owner.csrf},"card_id":{otherID},"request":{hex.EncodeToString(raw)}}
	w=call("POST",form,true,origin)
	if w.Code!=200{t.Fatalf("production preview: %d",w.Code)}
	match=regexp.MustCompile(`name="ticket" value="([0-9]+\.[0-9a-f]+)"`).FindStringSubmatch(w.Body.String())
	if len(match)!=2{t.Fatal("missing production preview ticket")}
	form.Set("action","issue");form.Set("epoch","1");form.Set("ticket",match[1]);form.Set("current_password",password);form.Set("confirmed","yes")
	w=call("POST",form,true,origin)
	if w.Code!=200 || w.Header().Get("Content-Type")!="application/octet-stream"{t.Fatalf("production download: %d",w.Code)}
	idBytes,_=hex.DecodeString(otherID);copy(id[:],idBytes)
	grant,err=sdk.CheckOfflineGrant(sdk.Config{Deployment:policy.scope.Deployment,TrustedKey:pub},w.Body.Bytes(),id,nonce,2,device,time.Now())
	if err!=nil||grant.License!=id{t.Fatal("production fixture grant verification",err)}
	if w:=call("POST",form,true,origin);w.Code!=409{t.Fatalf("production replay: %d",w.Code)}
	if err:=store.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&count);err!=nil||count!=2{t.Fatal("production fixture ledger count",count,err)}
}

func TestOfflineActivationModeFence(t *testing.T) {
	for _, tc := range []struct{ setting, mode string; secure, want bool }{
		{"","server",true,true}, {"","test",false,true},
		{"development","test",true,true}, {"production","server",true,true},
		{"development","server",true,false}, {"production","test",true,false},
		{"production","server",false,false}, {"development","test",false,false},
		{"production","local",true,false}, {"unknown","server",true,false},
	} {
		if validOfflineActivationMode(tc.setting,tc.mode,tc.secure)!=tc.want {t.Fatalf("mode fence: %+v",tc)}
	}
}
