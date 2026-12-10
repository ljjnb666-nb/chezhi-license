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
	"chezhi.local/licenseprototype/internal/sdk"
)

func TestPostgresAutomaticLeaseTransactionCandidate(t *testing.T) {
	s, _ := postgresFixture(t)
	ctx := context.Background()
	// Install exact V10 in the disposable DB, then run the real migration.
	pgExec(t, s, "CREATE TABLE chezhi_schema(version integer PRIMARY KEY CHECK(version>0), applied_at timestamptz NOT NULL DEFAULT clock_timestamp())")
	for i, migration := range postgresMigrations[:10] {
		pgExec(t, s, migration)
		pgExec(t, s, "INSERT INTO chezhi_schema(version) VALUES ($1)", i+1)
	}
	var name string
	if err := s.pg.db.QueryRow("SELECT current_database()").Scan(&name); err != nil { t.Fatal(err) }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	if err := s.pg.setSigningPolicy(ctx, name, "none", hex.EncodeToString(pub)); err != nil { t.Fatal(err) }
	policy, err := readSigningPolicy(ctx,s.pg.db)
	if err != nil || policy == nil { t.Fatal("policy",err) }
	signer := &serverSigner{policy:*policy,private:priv}
	keys, err := s.issue(30,2,100,"test","automatic-lease-fixture")
	if err != nil || len(keys)!=2 { t.Fatal("cards",err) }
	hashes := make([]proof.Digest,2)
	for i,key := range keys {
		b, e := hex.DecodeString(license.HashKey(key))
		if e != nil || len(b)!=32 { t.Fatal("card hash",e) }
		copy(hashes[i][:],b)
	}
	device,err := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err != nil { t.Fatal(err) }
	point := elliptic.Marshal(device.Curve,device.X,device.Y)
	newChallenge := func(i int,op proof.Operation) proof.Challenge {
		t.Helper()
		c,e := s.pg.issueProofChallenge(ctx,policy.scope,op,hashes[i],point)
		if e != nil { t.Fatal(e) }
		return c
	}
	request, nonce, err := sdk.CreateOfflineRequest(policy.scope,device,time.Now().UTC())
	if err != nil { t.Fatal(err) }
	issue := func(c proof.Challenge,i int,op proof.Operation,raw []byte) (signedAuthorizationWithLease,error) {
		return s.pg.authorizeProofAndAutomaticLease(ctx,c.Nonce,policy.scope,op,hashes[i],point,signTestChallenge(t,c,device),raw,signer)
	}
	reject := func(result signedAuthorizationWithLease, err error) {
		t.Helper()
		if err==nil || len(result.Offline)!=0 || len(result.Online.Signature)!=0 || result.Online.Claims.Revision!=0 {
			t.Fatal("failed transaction returned authorization",err)
		}
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err:=s.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance WHERE actor='automatic'").Scan(&n);err!=nil||n!=want { t.Fatal("ledger count",n,err) }
	}
	checkUnused := func(i int) {
		t.Helper()
		id := hex.EncodeToString(hashes[i][:12])
		for _,c:=range pgSnapshot(t,s).Cards {
			if c.ID==id {
				if c.Activated!=nil || c.Device!="" { t.Fatal("failed transaction bound card") }
				return
			}
		}
		t.Fatal("card missing")
	}
	c := newChallenge(0,proof.Activate)
	// V10 refuses the new actor. No binding, no credential, no consumed
	// nonce. Apply the candidate CHECK only to this disposable database.
	result, err := issue(c,0,proof.Activate,request)
	reject(result,err);count(0);checkUnused(0)
	// Confirm the migration cannot adopt a changed V10 actor definition.
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance DROP CONSTRAINT issuance_actor_check")
	if err:=s.pg.migrate(ctx);err==nil { t.Fatal("accepted drifted V10 ledger") }
	if v,e:=schemaVersion(ctx,s.pg.db);e!=nil||v!=10 { t.Fatal("failed migration changed version",v,e) }
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance ADD CONSTRAINT issuance_actor_check CHECK (actor = 'admin')")
	// Preserve a pre-upgrade ledger row. This fixture uses synthetic
	// digests and is not an actual grant. It refers to the other issued card.
	pgExec(t,s,`INSERT INTO chezhi_offline_activation.issuance
		(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
		VALUES ($1,repeat('b',64),repeat('c',64),$2,repeat('d',64),1,1800000000,1800003600,repeat('e',64),'admin')`,
		hex.EncodeToString(policy.scope.Deployment[:]),hex.EncodeToString(hashes[1][:12]))
	var before string
	if err:=s.pg.db.QueryRow("SELECT row_to_json(i)::text FROM chezhi_offline_activation.issuance i WHERE actor='admin'").Scan(&before);err!=nil { t.Fatal(err) }
	pgInitialize(t,s)
	pgInitialize(t,s)
	if v,e:=schemaVersion(ctx,s.pg.db);e!=nil||v!=11 { t.Fatal("V11 version",v,e) }
	if err:=s.pg.verifyDatabase(ctx,"--migrator");err!=nil { t.Fatal("V11 verification",err) }
	var after string
	if err:=s.pg.db.QueryRow("SELECT row_to_json(i)::text FROM chezhi_offline_activation.issuance i WHERE actor='admin'").Scan(&after);err!=nil||after!=before { t.Fatal("migration changed existing issuance",err) }
	// Keep the existing manual row throughout the remaining transaction tests.
	if _,e:=s.pg.db.Exec(`INSERT INTO chezhi_offline_activation.issuance
		(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
		SELECT deployment,repeat('9',64),request_sha256,card_id,device,revision,issued_at,issued_at+604801,grant_sha256,'automatic'
		FROM chezhi_offline_activation.issuance WHERE actor='admin'`);e==nil { t.Fatal("SQL accepted excess automatic TTL") }
	count(0)
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance ADD CONSTRAINT reject_automatic_fixture CHECK (false) NOT VALID")
	result,err=issue(c,0,proof.Activate,request)
	reject(result,err);count(0);checkUnused(0)
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance DROP CONSTRAINT reject_automatic_fixture")
	// Retry exact challenge after rollback; both signed outputs commit.
	result,err=issue(c,0,proof.Activate,request)
	if err!=nil { t.Fatal(err) }
	online:=result.Online.Claims
	if err:=proof.VerifyCredential(online,policy.scope,online.License,online.Device,pub,result.Online.Signature,time.Now().UTC());err!=nil { t.Fatal(err) }
	grant,err:=sdk.CheckOfflineGrant(sdk.Config{Deployment:policy.scope.Deployment,TrustedKey:pub},result.Offline,online.License,nonce,online.Revision,device,time.Now().UTC())
	if err!=nil || grant.Revision!=online.Revision || grant.LicenseExpiresAt!=online.LicenseExpiresAt ||
		grant.ExpiresAt-grant.IssuedAt!=604800 { t.Fatal("verified lease",err) }
	var actor, stored string
	sum:=sha256.Sum256(result.Offline)
	if err:=s.pg.db.QueryRow("SELECT actor,grant_sha256 FROM chezhi_offline_activation.issuance WHERE actor='automatic'").Scan(&actor,&stored);err!=nil ||
		actor!="automatic" || stored!=hex.EncodeToString(sum[:]) { t.Fatal("ledger attribution",err) }
	count(1)
	// A fresh challenge for a different card cannot reuse the same lease
	// nonce; failed issuance must leave that other card unused.
	second:=newChallenge(1,proof.Activate)
	result,err=issue(second,1,proof.Activate,request)
	reject(result,err)
	if !errors.Is(err,errOfflineReplay) { t.Fatal("wrong replay outcome",err) }
	checkUnused(1);count(1)
	// Valid online-only path still works without requiring an automatic lease.
	ordinary,err:=s.pg.authorizeProof(ctx,second.Nonce,policy.scope,proof.Activate,hashes[1],point,
		signTestChallenge(t,second,device),priv,time.Minute)
	if err!=nil || len(ordinary.Signature)!=64 { t.Fatal("old client failed after rollback",err) }
	count(1)
	fresh,_,err:=sdk.CreateOfflineRequest(policy.scope,device,time.Now().UTC())
	if err!=nil { t.Fatal(err) }
	renew:=newChallenge(0,proof.Renew)
	result,err=issue(renew,0,proof.Renew,fresh)
	if err!=nil || result.Online.Claims.Revision!=online.Revision { t.Fatal("renew",err) }
	count(2)
	if err:=s.change(hex.EncodeToString(hashes[0][:12]),"revoke");err!=nil { t.Fatal(err) }
	afterRevocation:=newChallenge(0,proof.Renew)
	newRaw,_,err:=sdk.CreateOfflineRequest(policy.scope,device,time.Now().UTC())
	if err!=nil { t.Fatal(err) }
	result,err=issue(afterRevocation,0,proof.Renew,newRaw)
	reject(result,err);count(2)
}
