package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/licenseclient"
	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
	"github.com/lib/pq"
)

// L3 baseline: reproduce the actual legacy restore/rebind behavior before
// designing any scope-preserving relocation. Never modify the production
// recovery contract just to make a client compatibility test green.
func TestPostgresCloudL3V11RestoreScopeBoundary(t *testing.T) {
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
		if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&n); err != nil || !strings.HasPrefix(n, "chezhi_test_") {
			t.Fatal("not an isolated fixture database")
		}
		return n
	}
	src, dst := name(source), name(target)
	if src == dst {
		t.Fatal("restore target aliases source")
	}
	if err := source.pg.offlineSecurity(ctx, src, "test"); err != nil {
		t.Fatal("fixture mode", err)
	}
	if err := source.pg.initializeOwner(ctx, "isolated migration fixture owner password"); err != nil {
		t.Fatal("fixture owner", err)
	}
	legacy, err := source.issue(30, 3, 100, "test", "l3-historical", "admin")
	if err != nil || len(legacy) != 3 {
		t.Fatal("historical cards", err)
	}
	if got, err := source.validate(legacy[0], "legacy-device"); err != nil || !got.Valid {
		t.Fatal("historical binding", err)
	}
	if err := source.change(license.HashKey(legacy[1])[:24], "revoke"); err != nil {
		t.Fatal("historical revoke", err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.pg.setSigningPolicy(ctx, src, "none", hex.EncodeToString(pub)); err != nil {
		t.Fatal("source signing policy", err)
	}
	policy := func(s *Store) *signingPolicy {
		t.Helper()
		p, err := readSigningPolicy(ctx, s.pg.db)
		if err != nil || p == nil {
			t.Fatal("missing signing policy", err)
		}
		return p
	}
	original := policy(source)
	secure, err := source.issue(30, 1, 100, "test", "l3-secure")
	if err != nil || len(secure) != 1 {
		t.Fatal("secure fixture card", err)
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := func(s *Store, p *signingPolicy) *httptest.Server {
		config := &serverConfig{secure: true, demo: true, signer: &serverSigner{policy: *p, private: private},
			automaticLease: "development", signedDecision: "development", licenseRate: 60, publicRate: 240}
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			settings := serverRequest{config: config, source: digestSecret("l3-fixture"), id: "l3-fixture", secure: r.TLS != nil}
			Web{s: s}.licenseV2(w, r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, settings)))
		}))
	}
	client := func(server *httptest.Server, scope proof.Scope) *licenseclient.Client {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		c, err := licenseclient.New(server.URL, scope, pub, roots)
		if err != nil {
			t.Fatal("reference client", err)
		}
		t.Cleanup(c.Close)
		return c
	}
	beforeServer := start(source, original)
	t.Cleanup(beforeServer.Close)
	oldClient := client(beforeServer, original.scope)
	request, nonce, err := sdk.CreateOfflineRequest(original.scope, device, time.Now().UTC())
	if err != nil {
		t.Fatal("source lease request", err)
	}
	claims, oldWire, err := oldClient.AuthorizeWithLease(ctx, proof.Activate, secure[0], device, request)
	if err != nil || len(oldWire) != sdk.LeaseGrantSize || claims.Revision == 0 {
		t.Fatal("source activation and lease", err)
	}
	oldTrust := sdk.Config{Deployment: original.scope.Deployment, TrustedKey: pub}
	oldGrant, err := sdk.CheckOfflineGrant(oldTrust, oldWire, claims.License, nonce, claims.Revision, device, time.Now().UTC())
	if err != nil || oldGrant.LicenseExpiresAt != claims.LicenseExpiresAt {
		t.Fatal("source offline lease verification", err)
	}
	beforeServer.Close()

	// Compare complete business row values, not just counts. Security recovery
	// intentionally resets sessions/challenges and appends a security audit.
	snapshot := func(s *Store) string {
		t.Helper()
		var raw string
		err := s.pg.db.QueryRowContext(ctx, `SELECT json_build_object(
			'cards',(SELECT json_agg(c ORDER BY c.id) FROM chezhi_cards c),
			'orders',(SELECT json_agg(o ORDER BY o.ref) FROM chezhi_orders o),
			'bindings',(SELECT json_agg(b ORDER BY b.card_id) FROM chezhi_secure_bindings b),
			'plans',(SELECT json_agg(p ORDER BY p.days) FROM chezhi_plans p),
			'owner',(SELECT row_to_json(o) FROM chezhi_owner o WHERE singleton),
			'lease_issuance',(SELECT json_agg(i ORDER BY i.deployment,i.nonce) FROM chezhi_offline_activation.issuance i))::text`).Scan(&raw)
		if err != nil || raw == "" {
			t.Fatal("business snapshot failed", err)
		}
		return raw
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
	native(dump, "pg_restore", "-U", "postgres", "-d", dst, "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl")
	if snapshot(target) != frozen || policy(target).scope != original.scope {
		t.Fatal("native V11 restore changed business or signing scope")
	}
	if v, err := schemaVersion(ctx, target.pg.db); err != nil || v != 11 {
		t.Fatal("restored source is not V11", v, err)
	}
	if release, err := target.pg.attachDeployment(ctx, "test"); err == nil {
		release()
		t.Fatal("unrebound restored database accepted runtime")
	}
	if err := target.pg.offlineSecurity(ctx, dst, ""); err != nil {
		t.Fatal("existing disaster recovery failed", err)
	}
	recovered := policy(target)
	if recovered.scope == original.scope || !bytes.Equal(recovered.public, original.public) {
		t.Fatal("unexpected disaster-recovery signing identity behavior")
	}
	if snapshot(target) != frozen || snapshot(source) != frozen || policy(source).scope != original.scope {
		t.Fatal("recovery changed frozen business state or source")
	}
	var history int
	if err := target.pg.db.QueryRowContext(ctx, "SELECT count(*) FROM chezhi_signing_history").Scan(&history); err != nil || history != 2 {
		t.Fatal("recovery history", history, err)
	}

	role := "l3_restore_" + randomToken()[:16]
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
	ring, err := cardvault.NewKeyRing(bytes.Repeat([]byte{51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.pg.migrateCardRecovery(ctx, dst, role, ring); err != nil {
		t.Fatal("restored V11 to V12 migration", err)
	}
	if v, err := schemaVersion(ctx, target.pg.db); err != nil || v != 12 {
		t.Fatal("V12 not registered", v, err)
	}
	if snapshot(target) != frozen || policy(target).scope != recovered.scope {
		t.Fatal("V12 registration changed historical business or recovered scope")
	}
	var sealed, expected int
	if err := target.pg.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM chezhi_card_recovery.sealed),
		(SELECT count(*) FROM chezhi_card_recovery.expected)`).Scan(&sealed, &expected); err != nil || sealed != 0 || expected != 0 {
		t.Fatal("fabricated historical plaintext recovery")
	}
	if err := target.pg.verifyDatabase(ctx, "--migrator"); err != nil {
		t.Fatal("V12 catalog/grants", err)
	}
	var namespace []byte
	if err := target.pg.db.QueryRowContext(ctx, "SELECT namespace FROM chezhi_card_recovery.policy").Scan(&namespace); err != nil {
		t.Fatal(err)
	}
	vault := &cardRecoveryStore{vault: ring}
	copy(vault.namespace[:], namespace)
	target.pg.cardVault = vault

	afterServer := start(target, recovered)
	defer afterServer.Close()
	// Both reference clients trust the exact same destination TLS certificate
	// and original signing public key. The only difference is signing scope.
	if _, err := client(afterServer, original.scope).Authorize(ctx, proof.Validate, secure[0], device); err == nil {
		t.Fatal("old scope unexpectedly accepted after disaster recovery")
	}
	newClient := client(afterServer, recovered.scope)
	validated, err := newClient.Authorize(ctx, proof.Validate, secure[0], device)
	if err != nil || validated.Revision != claims.Revision || validated.LicenseExpiresAt != claims.LicenseExpiresAt {
		t.Fatal("recovered scope cannot validate unchanged binding/expiry", err)
	}
	newTrust := sdk.Config{Deployment: recovered.scope.Deployment, TrustedKey: pub}
	if _, err := sdk.CheckOfflineGrant(newTrust, oldWire, claims.License, nonce, claims.Revision, device, time.Now().UTC()); err == nil {
		t.Fatal("old offline grant accepted under new scope")
	}
	if grant, err := sdk.CheckOfflineGrant(oldTrust, oldWire, claims.License, nonce, claims.Revision, device, time.Now().UTC()); err != nil || grant != oldGrant {
		t.Fatal("old locally held grant unexpectedly changed", err)
	}
	// Even a client provisioned with the new scope cannot reuse a request
	// signed for the old scope. The failed exchange must not add an issuance.
	if got, wire, err := newClient.AuthorizeWithLease(ctx, proof.Renew, secure[0], device, request); err == nil || len(wire) != 0 || got.Revision != 0 {
		t.Fatal("old scope lease request replay accepted", err)
	}
	if snapshot(target) != frozen {
		t.Fatal("failed lease exchange changed migrated business data or ledger")
	}
	fresh, freshNonce, err := sdk.CreateOfflineRequest(recovered.scope, device, time.Now().UTC())
	if err != nil {
		t.Fatal("new scope lease request", err)
	}
	renewed, wire, err := newClient.AuthorizeWithLease(ctx, proof.Renew, secure[0], device, fresh)
	if err != nil || len(wire) != sdk.LeaseGrantSize || renewed.Revision != claims.Revision || renewed.LicenseExpiresAt != claims.LicenseExpiresAt {
		t.Fatal("new scope renewal did not preserve license", err)
	}
	if _, err := sdk.CheckOfflineGrant(newTrust, wire, renewed.License, freshNonce, renewed.Revision, device, time.Now().UTC()); err != nil {
		t.Fatal("new scope lease verification", err)
	}
	var ledgerCount int
	if err := target.pg.db.QueryRowContext(ctx, "SELECT count(*) FROM chezhi_offline_activation.issuance").Scan(&ledgerCount); err != nil || ledgerCount != 2 {
		t.Fatal("historical and new issuance ledger count", ledgerCount, err)
	}
	t.Log("L3_OFFLINE_LEASE_SCOPE_BOUNDARY_AND_RENEWAL PASS")
	if snapshot(source) != frozen || policy(source).scope != original.scope {
		t.Fatal("source changed during isolated target verification")
	}
	t.Log("L3_V11_NATIVE_RESTORE_AND_V12_REGISTERED PASS")
	t.Log("L3_RECOVERY_SCOPE_ROTATION_OLD_CLIENT_DENIED PASS; seamless relocation HOLD")
}
