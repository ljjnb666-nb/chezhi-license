package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureTLS(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := time.Now()
	rootKey := makeKey()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CheZhi isolated PostgreSQL test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := makeKey()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-ca.cer"), ca, 0600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca}, PrivateKey: leafKey}
}

// The disposable Windows fixture launches this test executable with an
// isolated cluster and an empty coordination folder for one upgrade run.
func TestServePostgresWindowsUpgradeFixture(t *testing.T) {
	dir := os.Getenv("CHEZHI_M10B_PG_FIXTURE_DIR")
	if dir == "" {
		t.Skip("requires the Windows upgrade fixture")
	}
	dsn, err := url.Parse(os.Getenv("CHEZHI_TEST_DATABASE_URL"))
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !filepath.IsAbs(dir) || err != nil ||
		dsn.Scheme != "postgres" || dsn.Hostname() != "127.0.0.1" || dsn.User.Username() != "chezhi_fixture" ||
		dsn.Path != "/postgres" {
		t.Fatal("requires a disposable loopback fixture cluster")
	}
	ctx := context.Background()
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	var db string
	if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&db); err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.pg.setSigningPolicy(ctx, db, "none", hex.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	policy, err := readSigningPolicy(ctx, s.pg.db)
	if err != nil || policy == nil {
		t.Fatal("could not initialize fixture signing policy", err)
	}
	cards, err := s.issue(30, 1, 0, "test", "windows-upgrade-fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-card.txt"), []byte(cards[0]), 0600); err != nil {
		t.Fatal(err)
	}

	type bindingSnapshot struct {
		count, revision         uint64
		card, publicKey, device string
		activated, expires      string
	}
	readBinding := func(ctx context.Context) (bindingSnapshot, error) {
		var binding bindingSnapshot
		err := s.pg.db.QueryRowContext(ctx, `SELECT count(*) OVER (), b.revision, b.card_id, b.public_key, c.device, c.activated, c.expires
			FROM chezhi_secure_bindings b JOIN chezhi_cards c ON c.id=b.card_id
			WHERE b.public_key <> '' LIMIT 1`).Scan(&binding.count, &binding.revision, &binding.card, &binding.publicKey,
			&binding.device, &binding.activated, &binding.expires)
		if err == nil {
			_, err = parseSQLTime(binding.activated)
		}
		if err == nil {
			_, err = parseSQLTime(binding.expires)
		}
		return binding, err
	}
	var initial atomic.Pointer[bindingSnapshot]
	var activations, validations atomic.Uint64
	config := &serverConfig{secure: true, signer: &serverSigner{policy: *policy, private: private}, licenseRate: 240, publicRate: 480}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !isV2Path(req.URL.Path) {
			http.NotFound(w, req)
			return
		}
		settings := serverRequest{config: config, source: digestSecret("windows-upgrade-fixture"), secure: req.TLS != nil}
		reply := httptest.NewRecorder()
		Web{s: s}.licenseV2(reply, req.WithContext(context.WithValue(req.Context(), serverRequestKey{}, settings)))
		if reply.Code == http.StatusOK {
			switch req.URL.Path {
			case "/api/v2/licenses/activate":
				activations.Add(1)
				if snapshot, err := readBinding(req.Context()); err == nil {
					initial.CompareAndSwap(nil, &snapshot)
				}
			case "/api/v2/licenses/validate":
				validations.Add(1)
			}
		}
		for name, values := range reply.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(reply.Code)
		_, _ = w.Write(reply.Body.Bytes())
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{fixtureTLS(t, dir)}}
	server.StartTLS()
	defer server.Close()

	contents := fmt.Sprintf("%s\n%x\n%x\n", server.URL, policy.scope.Deployment, pub)
	if err := os.WriteFile(filepath.Join(dir, "fixture.tmp"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "fixture.tmp"), filepath.Join(dir, "fixture.txt")); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(6 * time.Minute)
	defer timer.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-timer.C:
			t.Fatal("Windows upgrade fixture did not complete")
		case <-tick.C:
		}
		if _, err := os.Stat(filepath.Join(dir, "finish")); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	server.Close()
	before := initial.Load()
	after, err := readBinding(ctx)
	if err != nil || before == nil {
		t.Fatal("could not read both confirmed binding snapshots", err)
	}
	if before.count != 1 || after.count != 1 || before.revision == 0 || before.revision != after.revision ||
		before.card != after.card || before.publicKey != after.publicKey || before.device != after.device ||
		before.activated != after.activated || before.expires != after.expires ||
		activations.Load() != 1 || validations.Load() < 2 {
		t.Fatalf("binding changed after upgrade: count=%d revision=%d→%d activate=%d validate=%d",
			after.count, before.revision, after.revision, activations.Load(), validations.Load())
	}
	t.Logf("FIXTURE_REAL_POSTGRES_SINGLE_BINDING_PASS count=%d revision=%d→%d activate=%d validate=%d",
		after.count, before.revision, after.revision, activations.Load(), validations.Load())
}
