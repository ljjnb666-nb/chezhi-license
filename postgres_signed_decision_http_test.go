package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/licenseclient"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
)

func TestPostgresSignedDecisionHTTP(t *testing.T){
	s,_:=postgresFixture(t);pgInitialize(t,s);ctx:=context.Background()
	var name string
	if err:=s.pg.db.QueryRow("SELECT current_database()").Scan(&name);err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
	if err=s.pg.setSigningPolicy(ctx,name,"none",hex.EncodeToString(pub));err!=nil{t.Fatal(err)}
	policy,err:=readSigningPolicy(ctx,s.pg.db);if err!=nil||policy==nil{t.Fatal("policy",err)}
	signer:=&serverSigner{policy:*policy,private:priv}
	// Issue historical fixtures using the store clock so their order/card
	// creation timestamps allow a later expired activation without violating
	// the foreign key or the paid-duration invariant. Restore real time before HTTP.
	fixtureNow:=time.Now().UTC().Truncate(time.Second)
	s.now=func() time.Time{return fixtureNow.Add(-31*24*time.Hour)}
	keys,err:=s.issue(30,2,100,"test","decision-http-fixture")
	s.now=time.Now
	if err!=nil||len(keys)!=2{t.Fatal("cards",err)}
	key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	other,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	start:=func(mode string)*httptest.Server{
		config:=&serverConfig{secure:true,demo:true,signer:signer,signedDecision:mode,licenseRate:120,publicRate:240}
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			settings:=serverRequest{config:config,source:digestSecret("decision-http"),id:"decision-http",secure:r.TLS!=nil}
			Web{s:s}.licenseV2(w,r.WithContext(context.WithValue(r.Context(),serverRequestKey{},settings)))
		}))
	}
	off,on:=start(""),start("development");defer off.Close();defer on.Close()
	config:=func(server *httptest.Server)sdk.Config{
		roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
		return sdk.Config{Origin:server.URL,Deployment:policy.scope.Deployment,TrustedKey:pub,Roots:roots}
	}
	disabled,enabled:=config(off),config(on)
	d,status:=sdk.AuthorizeDecision(ctx,disabled,proof.Activate,keys[0],key)
	if status==sdk.OK||d!=(sdk.Decision{}){t.Fatal("disabled decision",status)}
	check:=func(card string,device *ecdsa.PrivateKey,want proof.DenialReason){
		t.Helper();d,status:=sdk.AuthorizeDecision(ctx,enabled,proof.Validate,card,device)
		if status!=sdk.Denied||d.Online!=(sdk.Result{})||d.Reason!=want||(want!=0&&d.DenialRevision==0)||(want==0&&d.DenialRevision!=0){t.Fatal("negative decision",want,status,d)}
	}
	check(keys[0],key,proof.DeviceRecoveryRequired)
	check("unknown-card-fixture",key,0)
	d,status=sdk.AuthorizeDecision(ctx,enabled,proof.Activate,keys[0],key)
	if status!=sdk.OK||d.Online.Revision==0||d.Reason!=0||d.DenialRevision!=0{t.Fatal("positive decision",status)}
	check(keys[0],other,proof.DeviceMismatch)
	// Expired card fixture: use a separately activated card and keep its
	// historical activation before the new expiry. No production data.
	d,status=sdk.AuthorizeDecision(ctx,enabled,proof.Activate,keys[1],key)
	if status!=sdk.OK{t.Fatal("second activation",status)}
	var cardID string
	for _,card:=range pgSnapshot(t,s).Cards{
		if card.Hash!=""&&card.Hash==license.HashKey(keys[1]){cardID=card.ID}
	}
	if cardID==""{t.Fatal("fixture card identity")}
	// Persist canonical chezhi_instant values, not Unix seconds. Preserve
	// expires = activated + days*86400 and activated >= created.
	expiredAt:=fixtureNow.Add(-time.Minute)
	activatedAt:=expiredAt.Add(-30*24*time.Hour)
	if _,err=s.pg.db.Exec("UPDATE chezhi_cards SET activated=$2,expires=$3,auth_epoch=auth_epoch+1 WHERE id=$1",cardID,sqlTime(activatedAt),sqlTime(expiredAt));err!=nil{t.Fatal(err)}
	check(keys[1],key,proof.CardExpired)
	if err=s.change(cardID,"revoke");err!=nil{t.Fatal(err)}
	check(keys[1],key,proof.CardRevoked)
	old,err:=licenseclient.New(on.URL,policy.scope,pub,enabled.Roots);if err!=nil{t.Fatal(err)};defer old.Close()
	if _,err=old.Authorize(ctx,proof.Validate,keys[0],key);err!=nil{t.Fatal("legacy success",err)}
	if _,err=old.Authorize(ctx,proof.Validate,keys[1],key);err==nil{t.Fatal("legacy denial")}
	var typed *licenseclient.VerifiedDenial
	if errors.As(err,&typed){t.Fatal("legacy response changed")}
	for _,path:=range []string{"decision/challenge","decision/unknown","decision/renew?x=1","decision/%72enew"}{
		res,e:=on.Client().Post(on.URL+"/api/v2/licenses/"+path,"application/json",strings.NewReader("{}"))
		if e!=nil{t.Fatal(e)};res.Body.Close()
		if res.StatusCode!=404{t.Fatal("unexpected route",path,res.StatusCode)}
	}
}
