package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/licenseclient"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
	"github.com/lib/pq"
)

// Hypothesis test ONLY: what happens to existing client trust if a future
// independently reviewed relocation can safely retain the scope? The inline
// binding mutation is confined to random test databases, not an implementation
// of relocation, approval consumption, physical fencing or key transfer.
func TestPostgresCloudL3SameOriginCompatibilityHypothesis(t *testing.T) {
	container := os.Getenv("CHEZHI_TEST_POSTGRES_CONTAINER")
	if container == "" {
		t.Skip("native isolated PostgreSQL container required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	source, _ := postgresFixture(t)
	target, _ := postgresFixture(t)
	pgInitialize(t, source)
	name := func(s *Store) string {
		t.Helper()
		var n string
		if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&n); err != nil ||
			!strings.HasPrefix(n, "chezhi_test_") {
			t.Fatal("not isolated fixture")
		}
		return n
	}
	src, dst := name(source), name(target)
	if src == dst {
		t.Fatal("fixture aliases")
	}
	if err := source.pg.offlineSecurity(ctx, src, "test"); err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.pg.setSigningPolicy(ctx, src, "none", hex.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	policy, err := readSigningPolicy(ctx, source.pg.db)
	if err != nil || policy == nil {
		t.Fatal("source policy", err)
	}
	clock := time.Now().UTC().Truncate(time.Second)
	source.now = func() time.Time { return clock.Add(-31*24*time.Hour) }
	cards, err := source.issue(30, 3, 100, "test", "l3-same-origin-fixture")
	source.now = time.Now
	if err != nil || len(cards) != 3 {
		t.Fatal("fixture cards", err)
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Single TLS listener and immutable client trust; serialized routing
	// provides a test-only outage/drain, not physical host isolation.
	var mu sync.RWMutex
	active := source
	cfg := &serverConfig{secure: true, demo: true, signer: &serverSigner{policy: *policy, private: private},
		automaticLease: "development", signedDecision: "development", licenseRate: 120, publicRate: 240}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		if active == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		settings := serverRequest{config: cfg, source: digestSecret("l3-same-origin"), id: "l3-same-origin", secure: r.TLS != nil}
		Web{s: active}.licenseV2(w, r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, settings)))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := licenseclient.New(server.URL, policy.scope, pub, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	trust := sdk.Config{Origin: server.URL, Deployment: policy.scope.Deployment, TrustedKey: pub, Roots: roots}
	request, nonce, err := sdk.CreateOfflineRequest(policy.scope, device, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	claims, wire, err := client.AuthorizeWithLease(ctx, proof.Activate, cards[0], device, request)
	if err != nil || len(wire) != sdk.LeaseGrantSize {
		t.Fatal("original lease", err)
	}
	grant, err := sdk.CheckOfflineGrant(trust, wire, claims.License, nonce, claims.Revision, device, time.Now().UTC())
	if err != nil {
		t.Fatal("original grant", err)
	}
	for _, card := range cards[1:] {
		if _, err := client.Authorize(ctx, proof.Activate, card, device); err != nil {
			t.Fatal("negative fixture activation", err)
		}
	}
	if err := source.change(license.HashKey(cards[1])[:24], "revoke"); err != nil {
		t.Fatal(err)
	}
	expiry := clock.Add(-time.Minute)
	pgExec(t, source, "UPDATE chezhi_cards SET activated=$2,expires=$3,auth_epoch=auth_epoch+1 WHERE id=$1",
		license.HashKey(cards[2])[:24], sqlTime(expiry.Add(-30*24*time.Hour)), sqlTime(expiry))
	deny := func(card string, key *ecdsa.PrivateKey, reason proof.DenialReason) {
		t.Helper()
		decision, status := sdk.AuthorizeDecision(ctx, trust, proof.Validate, card, key)
		if status != sdk.Denied || decision.Reason != reason || decision.DenialRevision == 0 || decision.Online != (sdk.Result{}) {
			t.Fatal("expected signed denial", reason, status, decision)
		}
	}
	deny(cards[1], device, proof.CardRevoked)
	deny(cards[2], device, proof.CardExpired)
	deny(cards[0], other, proof.DeviceMismatch)
	snapshot := func(s *Store) string {
		t.Helper()
		var data string
		if err := s.pg.db.QueryRowContext(ctx, `SELECT json_build_object(
			'cards',(SELECT json_agg(c ORDER BY c.id) FROM chezhi_cards c),
			'orders',(SELECT json_agg(o ORDER BY o.ref) FROM chezhi_orders o),
			'bindings',(SELECT json_agg(b ORDER BY b.card_id) FROM chezhi_secure_bindings b),
			'issuance',(SELECT json_agg(i ORDER BY i.deployment,i.nonce) FROM chezhi_offline_activation.issuance i),
			'history',(SELECT json_agg(h ORDER BY h.deployment) FROM chezhi_signing_history h))::text`).Scan(&data); err != nil {
			t.Fatal("snapshot", err)
		}
		return data
	}
	mu.Lock()
	active = nil
	mu.Unlock()
	if _, err := client.Authorize(ctx, proof.Validate, cards[0], device); err == nil {
		t.Fatal("outage returned online authorization")
	}
	if got, err := sdk.CheckOfflineGrant(trust, wire, claims.License, nonce, claims.Revision, device, time.Now().UTC()); err != nil || got != grant {
		t.Fatal("offline during outage", err)
	}
	frozen := snapshot(source)
	native := func(input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", "-u", "postgres", container}, args...)...)
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("native fixture %s failed: %v", args[0], err)
		}
		return out
	}
	dump := native(nil, "pg_dump", "-U", "postgres", "-d", src, "-Fc", "--no-owner", "--no-acl")
	if os.Getenv("CHEZHI_TEST_L3_ENCRYPTED_RECEIVE") == "1" {
		dump = l3EncryptedReceiveFixture(t, ctx, container, dump)
	}
	native(dump, "pg_restore", "-U", "postgres", "-d", dst, "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl")
	if snapshot(target) != frozen {
		t.Fatal("restored snapshot differs")
	}
	if stop, err := target.pg.attachDeployment(ctx, "test"); err == nil {
		stop()
		t.Fatal("unrebound restore accepted runtime")
	}
	// TEST-ONLY counterfactual, not a production path. Do not modify signing
	// policy/history or the normal disaster-recovery implementation. There
	// is no production equivalent of this fixture setup.
	err = target.pg.transaction(ctx, &sql.TxOptions{}, func(ctx context.Context, tx *sql.Tx) error {
		var locked bool
		if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", deploymentLock).Scan(&locked); err != nil || !locked {
			return errDeployment
		}
		binding, matched, err := deploymentState(ctx, tx)
		if err != nil || matched || binding.mode != "test" {
			return errDeployment
		}
		for _, query := range []string{"DELETE FROM chezhi_sessions", "DELETE FROM chezhi_rate_limits", "DELETE FROM chezhi_challenges",
			`UPDATE chezhi_deployment SET generation=generation+1,database_name=current_database(),
			database_oid=(SELECT oid FROM pg_database WHERE datname=current_database()),
			cluster_id=(SELECT system_identifier FROM pg_control_system()) WHERE singleton`} {
			if err := dbExec(ctx, tx, query); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("test-only hypothesis setup", err)
	}
	role := "l3_same_origin_" + randomToken()[:16]
	q := pq.QuoteIdentifier(role)
	pgExec(t, target, "CREATE ROLE "+q+" LOGIN PASSWORD "+pq.QuoteLiteral(randomToken()))
	defer func() {
		pgExec(t, target, "DROP OWNED BY "+q)
		pgExec(t, target, "DROP ROLE "+q)
	}()
	grants, err := os.ReadFile("migration/postgres_runtime_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, target, strings.ReplaceAll(string(grants), "chezhi_runtime", q))
	ring, err := cardvault.NewKeyRing(bytes.Repeat([]byte{52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.pg.migrateCardRecovery(ctx, dst, role, ring); err != nil {
		t.Fatal("hypothesis V12 registration", err)
	}
	if err := target.pg.verifyDatabase(ctx, "--migrator"); err != nil {
		t.Fatal(err)
	}
	if v, err := schemaVersion(ctx, target.pg.db); err != nil || v != 12 {
		t.Fatal("schema", v, err)
	}
	restored, err := readSigningPolicy(ctx, target.pg.db)
	if err != nil || restored == nil || restored.scope != policy.scope || !bytes.Equal(restored.public, pub) || snapshot(target) != frozen {
		t.Fatal("hypothesis identity or snapshot changed", err)
	}
	var namespace []byte
	if err := target.pg.db.QueryRowContext(ctx, "SELECT namespace FROM chezhi_card_recovery.policy").Scan(&namespace); err != nil {
		t.Fatal(err)
	}
	vault := &cardRecoveryStore{vault: ring}
	copy(vault.namespace[:], namespace)
	target.pg.cardVault = vault
	mu.Lock()
	active = target
	mu.Unlock()

	// No new client, device, origin, public key or trust configuration.
	validated, err := client.Authorize(ctx, proof.Validate, cards[0], device)
	if err != nil || validated.License != claims.License || validated.Revision != claims.Revision ||
		validated.LicenseExpiresAt != claims.LicenseExpiresAt {
		t.Fatal("same client validation", err)
	}
	if got, err := sdk.CheckOfflineGrant(trust, wire, claims.License, nonce, claims.Revision, device, time.Now().UTC()); err != nil || got != grant {
		t.Fatal("same offline grant", err)
	}
	if meta, raw, err := client.AuthorizeWithLease(ctx, proof.Renew, cards[0], device, request); err == nil || meta.Revision != 0 || len(raw) != 0 {
		t.Fatal("source lease nonce replay accepted")
	}
	if snapshot(target) != frozen {
		t.Fatal("replay or validation modified business/ledger")
	}
	fresh, newNonce, err := sdk.CreateOfflineRequest(policy.scope, device, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	renewed, newWire, err := client.AuthorizeWithLease(ctx, proof.Renew, cards[0], device, fresh)
	if err != nil || renewed.Revision != claims.Revision || renewed.LicenseExpiresAt != claims.LicenseExpiresAt {
		t.Fatal("same client renewal", err)
	}
	if _, err := sdk.CheckOfflineGrant(trust, newWire, renewed.License, newNonce, renewed.Revision, device, time.Now().UTC()); err != nil {
		t.Fatal("renewed grant", err)
	}
	deny(cards[1], device, proof.CardRevoked)
	deny(cards[2], device, proof.CardExpired)
	deny(cards[0], other, proof.DeviceMismatch)
	var count int
	if err := target.pg.db.QueryRowContext(ctx, "SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&count); err != nil || count != 2 {
		t.Fatal("ledger", count, err)
	}
	if snapshot(source) != frozen {
		t.Fatal("source mutated")
	}
	t.Log("L3_SAME_ORIGIN_SCOPE_DEVICE_CLIENT_LEASE_HYPOTHESIS PASS")
	t.Log("L3_RESTORED_NONCE_REPLAY_AND_SIGNED_DENIAL_HYPOTHESIS PASS; production relocation HOLD")
}
