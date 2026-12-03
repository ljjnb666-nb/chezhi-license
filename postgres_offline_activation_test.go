package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
)

func TestPostgresOfflineActivationTransaction(t *testing.T) {
	s, dsn := postgresFixture(t)
	pgInitialize(t, s)
	ctx := context.Background()
	const password = "isolated offline owner password"
	if err := s.pg.initializeOwner(ctx, password); err != nil { t.Fatal(err) }
	var name string
	if err := s.pg.db.QueryRow("SELECT current_database()").Scan(&name); err != nil { t.Fatal(err) }
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	if err := s.pg.setSigningPolicy(ctx, name, "none", hex.EncodeToString(pub)); err != nil { t.Fatal(err) }
	policy, err := readSigningPolicy(ctx, s.pg.db)
	if err != nil || policy == nil { t.Fatal("policy", err) }
	signer := &serverSigner{policy:*policy, private:private}
	ledger, err := os.ReadFile("migration/offline-activation/ledger.sql")
	if err != nil { t.Fatal(err) }
	pgExec(t, s, string(ledger))
	peer, err := openPostgres(ctx, dsn)
	if err != nil { t.Fatal(err) }
	defer peer.db.Close()

	g := newAdminGateway(Web{s, "", "fixture-root", "127.0.0.1:12345"})
	if g.loadErr != nil { t.Fatal(g.loadErr) }
	token := randomToken()
	if err := s.pg.createSharedSession(ctx, "", token, "admin", "owner", g.revisions["admin"]); err != nil { t.Fatal(err) }
	owner := context.WithValue(ctx, accountRevisionKey{}, g.accountRevision)
	owner = context.WithValue(owner, sharedSessionKey{}, digestSecret(token))

	keys, err := s.issue(1, 2, 100, "test", "offline-transaction-fixture")
	if err != nil || len(keys)!=2 { t.Fatal("cards", err) }
	ids := make([]proof.LicenseID, len(keys))
	for i, key := range keys {
		id, err := hex.DecodeString(license.HashKey(key)[:24])
		if err != nil { t.Fatal(err) }
		copy(ids[i][:], id)
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	raw, nonce, err := sdk.CreateOfflineRequest(policy.scope, device, now)
	if err != nil { t.Fatal(err) }
	reject := func(c context.Context, id proof.LicenseID, epoch uint64, request []byte, secret string, signing *serverSigner) {
		t.Helper()
		if result, err := s.pg.issueOfflineGrant(c,id,epoch,request,secret,signing); err == nil || len(result)!=0 {
			t.Fatal("unexpected grant",err)
		}
	}
	reject(ctx, ids[0], 1, raw, password, signer)
	reject(owner, ids[0], 1, raw, "wrong password", signer)
	reject(owner, ids[0], 2, raw, password, signer)
	tampered := append([]byte(nil), raw...); tampered[len(tampered)-1] ^= 1
	reject(owner, ids[0], 1, tampered, password, signer)
	bad := append(ed25519.PrivateKey(nil), private...); bad[0] ^= 1
	reject(owner, ids[0], 1, raw, password, &serverSigner{policy:*policy,private:bad})
	var count int
	if err := s.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&count); err != nil || count!=0 { t.Fatal("ledger changed",err) }
	for _, c := range pgSnapshot(t,s).Cards {
		if c.Activated!=nil || c.Device!="" { t.Fatal("failed issue committed binding") }
	}
	// A ledger failure after binding and signing must roll back all writes.
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance ADD CONSTRAINT reject_fixture CHECK (false)")
	reject(owner, ids[0], 1, raw, password, signer)
	pgExec(t,s,"ALTER TABLE chezhi_offline_activation.issuance DROP CONSTRAINT reject_fixture")
	for _, c := range pgSnapshot(t,s).Cards {
		if c.Activated!=nil || c.Device!="" { t.Fatal("ledger failure committed binding") }
	}

	// The same request across two distinct cards and DB connections can
	// have exactly one winner; the other card must remain unused.
	var results [2][]byte
	var errs [2]error
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, store := range []*postgresStore{s.pg,peer} {
		wg.Add(1)
		go func(i int, p *postgresStore) {
			defer wg.Done(); <-start
			results[i], errs[i] = p.issueOfflineGrant(owner,ids[i],1,raw,password,signer)
		}(i,store)
	}
	close(start); wg.Wait()
	winner := -1
	for i := range results {
		if errs[i]==nil && len(results[i])>0 {
			if winner!=-1 { t.Fatal("double issuance") }
			winner=i
		} else if !errors.Is(errs[i],errOfflineReplay) || len(results[i])!=0 {
			t.Fatalf("unexpected losing result: %v",errs[i])
		}
	}
	if winner<0 { t.Fatal("no committed grant") }
	config := sdk.Config{Deployment:policy.scope.Deployment, TrustedKey:pub}
	grant, err := sdk.CheckOfflineGrant(config,results[winner],ids[winner],nonce,2,device,time.Now().UTC())
	if err!=nil || grant.Revision!=2 || grant.ExpiresAt!=grant.LicenseExpiresAt { t.Fatal("confirmed grant",err) }
	cards := pgSnapshot(t,s).Cards
	active := 0
	for _, c := range cards {
		if c.Activated!=nil {
			active++
			if c.ID!=hex.EncodeToString(ids[winner][:]) || c.Expires==nil || c.Expires.Unix()!=grant.LicenseExpiresAt { t.Fatal("wrong card activated") }
		}
	}
	if active!=1 { t.Fatal("replay changed other card") }
	var storedDigest string
	if err:=s.pg.db.QueryRow("SELECT grant_sha256 FROM chezhi_offline_activation.issuance").Scan(&storedDigest);err!=nil { t.Fatal(err) }
	sum := sha256.Sum256(results[winner])
	if storedDigest!=hex.EncodeToString(sum[:]) { t.Fatal("ledger digest mismatch") }
	reject(owner, ids[winner], 2, raw, password, signer)
	newRequest, _, err := sdk.CreateOfflineRequest(policy.scope,device,time.Now().UTC())
	if err!=nil { t.Fatal(err) }
	// Existing online V2 verification must recognize this binding without
	// repeating activation or changing the original expiry.
	cardHashBytes, _ := hex.DecodeString(license.HashKey(keys[winner]))
	var cardHash proof.Digest; copy(cardHash[:],cardHashBytes)
	// Correlate the imported grant with the actual purchased card before V2.
	// The online service still verifies the full hash and device challenge.
	correlated,err := sdk.CheckOfflineGrantForRevalidation(config,results[winner],ids[winner],cardHash,nonce,grant.Revision,device,time.Now().UTC())
	if err!=nil || correlated!=grant { t.Fatal("same-license revalidation correlation",err) }
	wrongHashBytes,err := hex.DecodeString(license.HashKey(keys[1-winner]))
	if err!=nil { t.Fatal(err) }
	var wrongHash proof.Digest; copy(wrongHash[:],wrongHashBytes)
	if _,err:=sdk.CheckOfflineGrantForRevalidation(config,results[winner],ids[winner],wrongHash,nonce,grant.Revision,device,time.Now().UTC());err==nil { t.Fatal("other purchased card accepted") }
	apiConfig := &serverConfig{secure: true, signer: signer, licenseRate: 60, publicRate: 240}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := serverRequest{config: apiConfig, source: digestSecret("offline-revalidation"),
			id: "offline-revalidation", secure: r.TLS != nil}
		Web{s: s}.licenseV2(w, r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, settings)))
	}))
	defer server.Close()
	config.Origin = server.URL
	config.Roots = x509.NewCertPool()
	config.Roots.AddCert(server.Certificate())
	online, status := sdk.Authorize(ctx,config,proof.Validate,keys[winner],device)
	if status!=sdk.OK || online.Revision!=grant.Revision || online.LicenseExpiresAt!=grant.LicenseExpiresAt {
		t.Fatalf("online revalidation status %v and metadata %+v", status, online)
	}

	if err:=s.change(hex.EncodeToString(ids[winner][:]),"revoke");err!=nil { t.Fatal(err) }
	// A revoked card cannot receive a fresh online credential even if the
	// previously issued offline file is still cryptographically valid.
	if receipt, status := sdk.Authorize(ctx, config, proof.Validate, keys[winner], device); status != sdk.Denied || receipt != (sdk.Result{}) {
		t.Fatalf("revoked offline card returned status %v and metadata %+v", status, receipt)
	}
	reject(owner, ids[winner], 3, newRequest, password, signer)
	if err:=s.pg.revokeSharedSession(ctx,token,"admin",false);err!=nil { t.Fatal(err) }
	reject(owner,ids[1-winner],1,newRequest,password,signer)
	if err:=s.pg.db.QueryRow("SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&count);err!=nil || count!=1 { t.Fatal("ledger changed after denial",err) }
}
