package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"chezhi.local/licenseprototype/internal/license"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/licenseclient"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
)

func TestPostgresAutomaticLeaseHTTP(t *testing.T) {
	s,_:=postgresFixture(t)
	pgInitialize(t,s)
	ctx:=context.Background()
	var name string
	if err:=s.pg.db.QueryRow("SELECT current_database()").Scan(&name);err!=nil { t.Fatal(err) }
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	if err:=s.pg.setSigningPolicy(ctx,name,"none",hex.EncodeToString(pub));err!=nil { t.Fatal(err) }
	policy,err:=readSigningPolicy(ctx,s.pg.db)
	if err!=nil||policy==nil { t.Fatal("policy",err) }
	signer:=&serverSigner{policy:*policy,private:priv}
	keys,err:=s.issue(30,1,100,"test","automatic-http-fixture")
	if err!=nil||len(keys)!=1 { t.Fatal("card",err) }
	device,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err!=nil { t.Fatal(err) }
	// Each server instance has immutable configuration.
	start:=func(mode string,decision string)*httptest.Server {
		config:=&serverConfig{secure:true,demo:true,signer:signer,automaticLease:mode,signedDecision:decision,licenseRate:60,publicRate:240}
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			settings:=serverRequest{config:config,source:digestSecret("automatic-http"),id:"automatic-http",secure:r.TLS!=nil}
			Web{s:s}.licenseV2(w,r.WithContext(context.WithValue(r.Context(),serverRequestKey{},settings)))
		}))
	}
	off,on:=start("",""),start("development","development")
	defer off.Close();defer on.Close()
	client:=func(server *httptest.Server)*licenseclient.Client {
		t.Helper()
		roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
		c,e:=licenseclient.New(server.URL,policy.scope,pub,roots)
		if e!=nil { t.Fatal(e) }
		return c
	}
	old,newClient:=client(off),client(on)
	defer old.Close();defer newClient.Close()
	request,nonce,err:=sdk.CreateOfflineRequest(policy.scope,device,time.Now().UTC())
	if err!=nil { t.Fatal(err) }
	claims,wire,err:=old.AuthorizeWithLease(ctx,proof.Activate,keys[0],device,request)
	if err==nil||len(wire)!=0||claims.Revision!=0 { t.Fatal("disabled lease issued") }
	count:=func(want int) {
		t.Helper()
		var n int
		if e:=s.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&n);e!=nil||n!=want { t.Fatal("ledger",n,e) }
	}
	count(0)
	claims,wire,err=newClient.AuthorizeWithLease(ctx,proof.Activate,keys[0],device,request)
	if err!=nil||len(wire)!=271 { t.Fatal("lease exchange",err) }
	grant,err:=sdk.CheckOfflineGrant(sdk.Config{Deployment:policy.scope.Deployment,TrustedKey:pub},wire,claims.License,nonce,claims.Revision,device,time.Now())
	if err!=nil||grant.Revision!=claims.Revision { t.Fatal("lease verification",err) }
	count(1)
	if _,err:=old.Authorize(ctx,proof.Validate,keys[0],device);err!=nil { t.Fatal("legacy validation",err) }
	if _,err:=newClient.Authorize(ctx,proof.Validate,keys[0],device);err!=nil { t.Fatal("enabled server changed legacy fields",err) }
	count(1)
	claims,wire,err=newClient.AuthorizeWithLease(ctx,proof.Renew,keys[0],device,request)
	if err==nil||len(wire)!=0||claims.Revision!=0 { t.Fatal("replay issued") }
	count(1)
	for _,path:=range []string{"lease/renew?x=1","lease/unknown","lease/challenge"} {
		res,e:=on.Client().Post(on.URL+"/api/v2/licenses/"+path,"application/json",strings.NewReader("{}"))
		if e!=nil { t.Fatal(e) }
		res.Body.Close()
		if res.StatusCode!=404 { t.Fatal("unexpected route",path,res.StatusCode) }
	}
	fresh,_,err:=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil { t.Fatal(err) }
	if _,wire,err=newClient.AuthorizeWithLease(ctx,proof.Renew,keys[0],device,fresh);err!=nil||len(wire)!=271 { t.Fatal("renew",err) }
	count(2)
	fresh,_,err=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil { t.Fatal(err) }
	config:=sdk.Config{Origin:on.URL,Deployment:policy.scope.Deployment,TrustedKey:pub,Roots:x509.NewCertPool()}
	config.Roots.AddCert(on.Certificate())
	meta,wire,status:=sdk.AuthorizeWithLease(ctx,config,proof.Renew,keys[0],device,fresh)
	if status!=sdk.OK||meta.Revision==0||len(wire)!=sdk.LeaseGrantSize {t.Fatal("SDK lease exchange",status)}
	count(3)
	meta,wire,status=sdk.AuthorizeWithLease(ctx,config,proof.Renew,keys[0],device,fresh)
	if status==sdk.OK||meta!=(sdk.Result{})||len(wire)!=0 {t.Fatal("SDK replay returned output",status)}
	count(3)
	// The fourth issuance within one hour is allowed (lost response,
	// reinstall/recovery tolerance); the fifth is durably rate-limited.
	fresh,_,err=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil {t.Fatal(err)}
	decision,wire,status:=sdk.AuthorizeWithLeaseDecision(ctx,config,proof.Renew,keys[0],device,fresh)
	if status!=sdk.OK||decision.Online.Revision==0||decision.Reason!=0||decision.DenialRevision!=0||len(wire)!=sdk.LeaseGrantSize {t.Fatal("fourth issue with decision",status)}
	count(4)
	fresh,_,err=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil {t.Fatal(err)}
	meta,wire,status=sdk.AuthorizeWithLease(ctx,config,proof.Renew,keys[0],device,fresh)
	if status!=sdk.RetryLater||meta!=(sdk.Result{})||len(wire)!=0 {t.Fatal("lease budget",status)}
	count(4)
	if _,err:=old.Authorize(ctx,proof.Validate,keys[0],device);err!=nil {t.Fatal("issuance limit blocked ordinary authorization",err)}
	count(4)
	scopeText:=hex.EncodeToString(policy.scope.Deployment[:])
	history,err:=s.pg.readLeaseHistory(ctx,scopeText,"automatic")
	if err!=nil||len(history.Rows)!=4||history.More {t.Fatal("automatic history",err)}
	for _,row:=range history.Rows{
		if row.Source!="自动签发"||row.Order!="automatic-http-fixture"||len(row.Device)!=12||row.Expires.Sub(row.Issued)>7*24*time.Hour {t.Fatal("history projection")}
	}
	manual,err:=s.pg.readLeaseHistory(ctx,scopeText,"admin")
	if err!=nil||len(manual.Rows)!=0{t.Fatal("source filter",err)}
	w:=Web{s:s,host:"example.invalid"}
	for _,tc:=range []struct{method,path,role string;want int}{
		{"GET","/?view=lease-history&actor=automatic","owner",200},
		{"GET","/?view=lease-history","viewer",403},
		{"POST","/?view=lease-history","owner",405},
		{"GET","/?view=lease-history&actor=unknown","owner",400},
	}{
		req:=httptest.NewRequest(tc.method,"https://example.invalid"+tc.path,nil)
		req=req.WithContext(context.WithValue(req.Context(),serverRequestKey{},serverRequest{config:&serverConfig{secure:true,demo:true,signer:signer},secure:true}))
		req=withPrincipal(req,Principal{Name:"admin",Role:tc.role})
		rec:=httptest.NewRecorder();w.ServeHTTP(rec,req)
		if rec.Code!=tc.want{t.Fatal("history route",tc,rec.Code)}
		if tc.want==200{
			body:=rec.Body.String()
			if !strings.Contains(body,"自动签发")||!strings.Contains(body,"automatic-http-fixture")||strings.Contains(body,keys[0])||strings.Contains(body,hex.EncodeToString(nonce[:])){t.Fatal("history exposure or rendering")}
		}
	}
	count(4)
	// Both switches are mandatory, even if one legacy endpoint is enabled.
	for _,m:=range [][2]string{{"development",""},{"","development"}}{
		partial:=start(m[0],m[1])
		c:=client(partial)
		d,raw,e:=c.AuthorizeWithLeaseDecision(ctx,proof.Renew,keys[0],device,fresh)
		c.Close();partial.Close()
		if e==nil||d.Revision!=0||len(raw)!=0{t.Fatal("partial opt-in accepted")}
	}
	var cardID string
	for _,card:=range pgSnapshot(t,s).Cards{if card.Hash==license.HashKey(keys[0]){cardID=card.ID}}
	if cardID==""{t.Fatal("missing card")}
	if err=s.change(cardID,"revoke");err!=nil{t.Fatal(err)}
	fresh,_,err=sdk.CreateOfflineRequest(policy.scope,device,time.Now())
	if err!=nil{t.Fatal(err)}
	decision,wire,status=sdk.AuthorizeWithLeaseDecision(ctx,config,proof.Renew,keys[0],device,fresh)
	if status!=sdk.Denied||decision.Reason!=proof.CardRevoked||decision.DenialRevision==0||
		decision.Online!=(sdk.Result{})||len(wire)!=0{t.Fatal("signed lease denial",status,decision)}
	count(4)
	// A malformed request cannot produce negative metadata or an issuance.
	bad:=append([]byte(nil),fresh...);bad[len(bad)-1]^=1
	decision,wire,status=sdk.AuthorizeWithLeaseDecision(ctx,config,proof.Renew,keys[0],device,bad)
	if status==sdk.OK||decision!=(sdk.Decision{})||len(wire)!=0{t.Fatal("invalid request returned evidence")}
	count(4)
}
