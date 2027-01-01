//go:build cloud_private_admin

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPrivateAdminTLSIdentityAndRouteBoundary(t *testing.T) {
	now := time.Now()
	serial := int64(0)
	issue := func(parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool, usage x509.ExtKeyUsage, expired bool) (*x509.Certificate, *ecdsa.PrivateKey, tls.Certificate) {
		t.Helper()
		serial++
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"},
			NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
			IsCA: isCA, KeyUsage: x509.KeyUsageDigitalSignature}
		if expired {
			template.NotAfter = now.Add(-time.Minute)
		}
		if isCA {
			template.KeyUsage |= x509.KeyUsageCertSign
		} else if usage != x509.ExtKeyUsageAny {
			template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
	}
	ca, caKey, _ := issue(nil, nil, true, x509.ExtKeyUsageAny, false)
	foreignCA, foreignKey, _ := issue(nil, nil, true, x509.ExtKeyUsageAny, false)
	leaf, _, valid := issue(ca, caKey, false, x509.ExtKeyUsageClientAuth, false)
	_, _, other := issue(ca, caKey, false, x509.ExtKeyUsageClientAuth, false)
	_, _, foreign := issue(foreignCA, foreignKey, false, x509.ExtKeyUsageClientAuth, false)
	expiredLeaf, _, expired := issue(ca, caKey, false, x509.ExtKeyUsageClientAuth, true)
	unconstrainedLeaf, _, unconstrained := issue(ca, caKey, false, x509.ExtKeyUsageAny, false)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	pin := func(cert *x509.Certificate) []byte {
		digest := sha256.Sum256(cert.Raw)
		return []byte(hex.EncodeToString(digest[:]) + "\n")
	}
	host := "admin.fixture.invalid"
	t.Run("identity_file_permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires POSIX file permissions")
		}
		caPath, pinPath := filepath.Join(t.TempDir(), "ca"), filepath.Join(t.TempDir(), "pin")
		if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pinPath, pin(leaf), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range []struct {
			host, ca, pin string
			access        bool
		}{
			{edgeHost, caPath, pinPath, false}, {host, caPath, pinPath, true},
			{host, caPath, "", false}, {host, "", pinPath, false},
		} {
			if cfg, check, err := privateMode(args.host, args.access, args.ca, args.pin); err == nil || cfg != nil || check != nil {
				t.Fatal("ambiguous/private phone configuration accepted")
			}
		}
		if cfg, check, err := privateMode(host, false, caPath, pinPath); err != nil || cfg == nil || check == nil {
			t.Fatal("valid private configuration", err)
		}
		if err := os.Chmod(pinPath, 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := privateMode(host, false, caPath, pinPath); err == nil {
			t.Fatal("unprotected pin accepted")
		}
	})
	cfg, check, err := privateIdentity(caPEM, pin(leaf))
	if err != nil || cfg == nil || check == nil {
		t.Fatal("valid private identity rejected", err)
	}
	for _, raw := range [][]byte{nil, []byte(strings.Repeat("0", 64)), []byte("wrong")} {
		if _, _, err := privateIdentity(caPEM, raw); err == nil {
			t.Fatal("bad pin accepted")
		}
	}
	if _, _, err := privateIdentity(append(append([]byte(nil), caPEM...), caPEM...), pin(leaf)); err == nil {
		t.Fatal("multiple CA accepted")
	}

	run := func(config *tls.Config, verify func(*http.Request) bool, cert *tls.Certificate, method, route, origin, assertion string, want int) {
		t.Helper()
		g := &gate{host: host, privateVerify: verify, budget: make(chan struct{}, 4),
			proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})}
		server := httptest.NewUnstartedServer(g)
		server.TLS = config.Clone()
		server.StartTLS()
		defer server.Close()
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		clientTLS := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if cert != nil {
			// Send the exact fixture cert even if the CA hint differs.
			clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		}
		tr := &http.Transport{TLSClientConfig: clientTLS}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		body := ""
		if method == http.MethodPost {
			body = "csrf=fixture"
		}
		req, err := http.NewRequest(method, server.URL+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if assertion != "" {
			req.Header.Set("Cf-Access-Jwt-Assertion", assertion)
		}
		res, err := client.Do(req)
		if want == 0 {
			if err == nil {
				res.Body.Close()
				t.Fatal("expected TLS handshake rejection")
			}
			return
		}
		if err != nil {
			t.Fatal("unexpected TLS error", err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("status %d want %d", res.StatusCode, want)
		}
	}
	run(cfg, check, &valid, "GET", "/login", "", "", 200)
	for _, path := range []string{"/login-ui.js", "/login-brand.webp"} {
		run(cfg, check, &valid, "GET", path, "", "", 200)
		run(cfg, check, &valid, "GET", path, "", "forged", 403)
		run(cfg, check, nil, "GET", path, "", "", 0)
	}
	run(cfg, check, &valid, "POST", "/login", "https://"+host, "", 200)
	run(cfg, check, &valid, "POST", "/login", "https://foreign.invalid", "", 403)
	run(cfg, check, &valid, "GET", "/login", "", "forged", 403)
	run(cfg, check, &valid, "GET", "/readyz", "", "", 404)
	run(cfg, check, &valid, "GET", "/api/v2/licenses/challenge", "", "", 404)
	for _, cert := range []*tls.Certificate{nil, &other, &foreign} {
		run(cfg, check, cert, "GET", "/login", "", "", 0)
	}
	for _, item := range []struct {
		leaf *x509.Certificate
		cert *tls.Certificate
	}{
		{expiredLeaf, &expired}, {unconstrainedLeaf, &unconstrained},
	} {
		c, v, err := privateIdentity(caPEM, pin(item.leaf))
		if err != nil {
			t.Fatal(err)
		}
		run(c, v, item.cert, "GET", "/login", "", "", 0)
	}
	t.Log("L4_PRIVATE_MTLS_PIN_EXCLUSIVE_IDENTITY_AND_ROUTE_BOUNDARY PASS")
}
