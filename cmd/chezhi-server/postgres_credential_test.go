package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestPostgresCommittedCredential(t *testing.T) {
	s, dsn := postgresFixture(t)
	pgInitialize(t, s)
	ctx := context.Background()
	peer, err := openPostgres(ctx, dsn)
	if err != nil { t.Fatal(err) }
	defer peer.db.Close()
	keys,err:=s.issue(30,1,100,"test","credential-fixture")
	if err!=nil { t.Fatal(err) }
	hashText:=license.HashKey(keys[0])
	raw,err:=hex.DecodeString(hashText)
	if err!=nil { t.Fatal(err) }
	var hash proof.Digest
	copy(hash[:],raw)
	device,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err!=nil { t.Fatal(err) }
	public:=elliptic.Marshal(device.Curve,device.X,device.Y)
	scope:=proof.Scope{Deployment:sha256.Sum256([]byte("credential fixture")),Product:"chezhi"}
	trusted,private,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }

	c,err:=s.pg.issueProofChallenge(ctx,scope,proof.Activate,hash,public)
	if err!=nil { t.Fatal(err) }
	sig:=signTestChallenge(t,c,device)
	badPrivate:=append(ed25519.PrivateKey(nil),private...)
	badPrivate[63]^=1
	failed,err:=peer.authorizeProof(ctx,c.Nonce,scope,proof.Activate,hash,public,sig,badPrivate,time.Minute)
	if err==nil || len(failed.Signature)!=0 || failed.Claims.Revision!=0 {
		t.Fatal("failed signer returned credentials",err)
	}
	card:=pgSnapshot(t,s).Cards[0]
	if card.Activated!=nil || card.Device!="" { t.Fatal("signing failure committed binding") }

	issued,err:=peer.authorizeProof(ctx,c.Nonce,scope,proof.Activate,hash,public,sig,private,time.Minute)
	if err!=nil { t.Fatal(err) }
	card=pgSnapshot(t,s).Cards[0]
	if card.Expires==nil || issued.Claims.Nonce!=c.Nonce || issued.Claims.Revision!=c.Epoch+1 || issued.Claims.LicenseExpiresAt!=card.Expires.Unix() ||
		issued.Claims.ExpiresAt-issued.Claims.IssuedAt!=60 {
		t.Fatal("wrong confirmed claims")
	}
	if err:=proof.VerifyCredential(issued.Claims,scope,issued.Claims.License,c.Device,trusted,issued.Signature,time.Unix(issued.Claims.IssuedAt,0));err!=nil {
		t.Fatal("cannot verify committed credential",err)
	}
	again,err:=peer.authorizeProof(ctx,c.Nonce,scope,proof.Activate,hash,public,sig,private,time.Minute)
	if !errors.Is(err,errChallengeInvalid) || len(again.Signature)!=0 { t.Fatal("replay",err) }

	renew,err:=s.pg.issueProofChallenge(ctx,scope,proof.Renew,hash,public)
	if err!=nil { t.Fatal(err) }
	refreshed,err:=peer.authorizeProof(ctx,renew.Nonce,scope,proof.Renew,hash,public,signTestChallenge(t,renew,device),private,time.Minute)
	if err!=nil || refreshed.Claims.Revision!=issued.Claims.Revision || refreshed.Claims.LicenseExpiresAt!=issued.Claims.LicenseExpiresAt {
		t.Fatal("renew changed entitlement",err)
	}
	stale,err:=s.pg.issueProofChallenge(ctx,scope,proof.Validate,hash,public)
	if err!=nil { t.Fatal(err) }
	if err:=s.change(card.ID,"revoke");err!=nil { t.Fatal(err) }
	denied,err:=peer.authorizeProof(ctx,stale.Nonce,scope,proof.Validate,hash,public,signTestChallenge(t,stale,device),private,time.Minute)
	if !errors.Is(err,errChallengeInvalid) || len(denied.Signature)!=0 { t.Fatal("revoked pending credential",err) }
}

func TestPostgresSignedDenialDecision(t *testing.T){
	s,_:=postgresFixture(t);pgInitialize(t,s);ctx:=context.Background()
	keys,err:=s.issue(30,1,100,"test","signed-denial-fixture");if err!=nil{t.Fatal(err)}
	hashRaw,err:=hex.DecodeString(license.HashKey(keys[0]));if err!=nil{t.Fatal(err)}
	var hash proof.Digest;copy(hash[:],hashRaw)
	scope:=proof.Scope{Deployment:sha256.Sum256([]byte("denial fixture")),Product:"chezhi"}
	trusted,private,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
	key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	other,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	challenge:=func(op proof.Operation,k *ecdsa.PrivateKey)(proof.Challenge,[]byte,[]byte){
		t.Helper();point:=elliptic.Marshal(k.Curve,k.X,k.Y)
		c,e:=s.pg.issueProofChallenge(ctx,scope,op,hash,point);if e!=nil{t.Fatal(e)}
		return c,point,signTestChallenge(t,c,k)
	}
	check:=func(op proof.Operation,k *ecdsa.PrivateKey,want proof.DenialReason){
		t.Helper();c,point,sig:=challenge(op,k)
		receipt,d,e:=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,op,hash,point,sig,private,time.Minute)
		if e!=nil||len(receipt.Signature)!=0||d.Claims.Reason!=want||
			proof.VerifyDenial(d.Claims,c,trusted,d.Signature,time.Now())!=nil{t.Fatal("signed denial",want,e)}
		receipt,d,e=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,op,hash,point,sig,private,time.Minute)
		if !errors.Is(e,errChallengeInvalid)||len(receipt.Signature)!=0||len(d.Signature)!=0{t.Fatal("replayed denial",e)}
	}
	check(proof.Validate,key,proof.DeviceRecoveryRequired)
	if pgSnapshot(t,s).Cards[0].Activated!=nil{t.Fatal("denial activated card")}
	c,point,sig:=challenge(proof.Activate,key)
	receipt,d,err:=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,proof.Activate,hash,point,sig,private,time.Minute)
	if err!=nil||len(receipt.Signature)!=64||len(d.Signature)!=0{t.Fatal("positive decision",err)}
	check(proof.Validate,other,proof.DeviceMismatch)
	card:=pgSnapshot(t,s).Cards[0]
	stale,point,sig:=challenge(proof.Validate,key)
	if err=s.change(card.ID,"revoke");err!=nil{t.Fatal(err)}
	receipt,d,err=s.pg.authorizeProofDecision(ctx,stale.Nonce,scope,proof.Validate,hash,point,sig,private,time.Minute)
	if !errors.Is(err,errChallengeInvalid)||len(receipt.Signature)!=0||len(d.Signature)!=0{t.Fatal("stale epoch signed",err)}
	check(proof.Validate,key,proof.CardRevoked)
	c,point,sig=challenge(proof.Validate,key)
	bad:=append([]byte(nil),sig...);bad[0]^=1
	receipt,d,err=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,proof.Validate,hash,point,bad,private,time.Minute)
	if err==nil||len(receipt.Signature)!=0||len(d.Signature)!=0{t.Fatal("unproven denial signed")}
	badKey:=append(ed25519.PrivateKey(nil),private...);badKey[63]^=1
	receipt,d,err=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,proof.Validate,hash,point,sig,badKey,time.Minute)
	if err==nil||len(receipt.Signature)!=0||len(d.Signature)!=0{t.Fatal("bad signing key")}
	receipt,d,err=s.pg.authorizeProofDecision(ctx,c.Nonce,scope,proof.Validate,hash,point,sig,private,time.Minute)
	if err!=nil||d.Claims.Reason!=proof.CardRevoked||len(receipt.Signature)!=0{t.Fatal("failed signer consumed challenge",err)}
}
