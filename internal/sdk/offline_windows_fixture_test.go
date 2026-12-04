//go:build windows

package sdk

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

// Only invoked with an explicit disposable CI directory. This is a test
// fixture, not a production signer or operator workflow.
func TestWindowsOfflineInteropFixture(t *testing.T) {
	dir := os.Getenv("CHEZHI_OFFLINE_INTEROP_FIXTURE")
	if dir == "" {
		t.Skip("explicit isolated interop fixture required")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "request.bin"))
	if err != nil {
		t.Fatal(err)
	}
	scope := proof.Scope{Deployment:proof.Digest{1}, Product:"chezhi"}
	q, sig, err := proof.ParseOfflineRequest(raw, scope)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := proof.VerifyOfflineRequest(q, scope, sig, now); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := proof.OfflineGrant{Scope:scope, License:proof.LicenseID{1}, Device:sha256.Sum256(q.PublicKey[:]),
		KeyID:sha256.Sum256(pub), Nonce:q.Nonce, Revision:2, IssuedAt:now.Unix(),
		ExpiresAt:now.Add(time.Hour).Unix(), LicenseExpiresAt:now.Add(2*time.Hour).Unix()}
	signed, err := proof.SignOfflineGrant(g, priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := proof.EncodeOfflineGrant(g, signed)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(claims proof.OfflineGrant) []byte {
		t.Helper()
		signature, err := proof.SignOfflineGrant(claims, priv)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proof.EncodeOfflineGrant(claims, signature)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	expired := g
	expired.IssuedAt = now.Add(-time.Hour).Unix()
	expired.ExpiresAt = now.Add(-time.Minute).Unix()
	future := g
	future.IssuedAt = now.Add(30 * time.Minute).Unix()
	for name, data := range map[string][]byte{"grant.bin":wire,"trust.bin":pub,
		"expired.bin":encode(expired),"future.bin":encode(future)} {
		f, err := os.OpenFile(filepath.Join(dir,name),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
		if err != nil {
			t.Fatal(err)
		}
		n, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil || n != len(data) {
			t.Fatal("fixture output failed")
		}
	}
	t.Log("OFFLINE_CNG_REQUEST_VERIFIED_AND_FIXTURE_SIGNED")
}
