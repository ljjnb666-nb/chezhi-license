package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestSigningRequiresArtifactForReleaseAndNoArtifactForWithdrawal(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := write("fixture.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	body := []byte("setup fixture")
	setup := write("Setup.exe", body)
	tampered := write("Different.exe", []byte("tamper bytes!"))
	now := time.Now().UTC().Add(-time.Minute)
	catalog := updatefeed.Catalog{Schema: updatefeed.Schema, Channel: "internal", Sequence: 2, Issued: now, Expires: now.Add(time.Hour),
		Release: &updatefeed.Release{Version: "1.2.3", Commit: strings.Repeat("a", 40), Policy: "normal", Bytes: int64(len(body)),
			PackageSHA256: fmt.Sprintf("%x", sha256.Sum256(body)), PublisherSHA256: strings.Repeat("b", 64)}}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	input := write("catalog.json", raw)
	output := filepath.Join(root, "signed")
	if err := run([]string{input, key, output}); err == nil {
		t.Fatal("signed release without its installer")
	}
	if err := run([]string{input, key, output, tampered}); err == nil {
		t.Fatal("signed mismatched installer bytes")
	}
	if err := run([]string{input, key, output, setup}); err != nil {
		t.Fatal(err)
	}
	catalog.Release = nil
	raw, err = json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	input = write("withdrawal.json", raw)
	output = filepath.Join(root, "withdrawn")
	if err := run([]string{input, key, output, setup}); err == nil {
		t.Fatal("withdrawal accepted an installer")
	}
	if err := run([]string{input, key, output}); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineRecoveryGrantSigning(t *testing.T) {
	next, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, body, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pemPath := write("authority.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	grant := updatefeed.RecoveryGrant{Schema: updatefeed.RecoverySchema, Channel: "internal", Epoch: 2,
		Floor: 45, CatalogKeys: []string{fmt.Sprintf("%x", next)}}
	body, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "signed")
	if err := run([]string{"recovery", write("grant.json", body), pemPath, output}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(output, "recovery.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join(output, "recovery.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if result, _, err := updatefeed.VerifyRecovery(raw, sig, authority, "internal", 45, []ed25519.PublicKey{next}); err != nil ||
		result.Epoch != grant.Epoch {
		t.Fatalf("signed recovery grant invalid: %v", err)
	}
	if _, _, err := updatefeed.VerifyRecovery(raw, sig, authority, "internal", 44, []ed25519.PublicKey{next}); err == nil {
		t.Fatal("grant authorized a different floor")
	}
	grant.CatalogKeys[0] = fmt.Sprintf("%x", authority)
	body, err = json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"recovery", write("shared-key.json", body), pemPath, filepath.Join(root, "invalid")}); err == nil {
		t.Fatal("recovery authority accepted itself as an update signing key")
	}
}
