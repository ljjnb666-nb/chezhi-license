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
