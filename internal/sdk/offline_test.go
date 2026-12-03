package sdk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

type publicOnlyOfflineDevice struct { key crypto.PublicKey }
func (d publicOnlyOfflineDevice) Public() crypto.PublicKey { return d.key }
func (d publicOnlyOfflineDevice) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("no private key")
}

func TestOfflineSDKDevicePossession(t *testing.T) {
	now := time.Unix(1800000000, 0)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	// Exercise the same callback adapter used by the existing Windows CNG ABI.
	point := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	provider, err := NewDeviceSigner(point, func(d [32]byte) (out [64]byte, err error) {
		r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
		if err == nil { r.FillBytes(out[:32]); s.FillBytes(out[32:]) }
		return out, err
	})
	if err != nil { t.Fatal(err) }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	c := Config{Deployment: proof.Digest{1}, TrustedKey: pub}
	scope := proof.Scope{Deployment:c.Deployment, Product:"chezhi"}
	request, nonce, err := CreateOfflineRequest(scope, provider, now)
	if err != nil { t.Fatal(err) }
	q, signed, err := proof.ParseOfflineRequest(request, scope)
	if err != nil || q.Nonce != nonce { t.Fatalf("request: %v", err) }
	if err := proof.VerifyOfflineRequest(q, scope, signed, now); err != nil { t.Fatal(err) }
	g := proof.OfflineGrant{Scope:scope, License:proof.LicenseID{1}, Device:sha256.Sum256(point),
		KeyID:sha256.Sum256(pub), Nonce:nonce, Revision:2, IssuedAt:now.Unix(),
		ExpiresAt:now.Add(time.Hour).Unix(), LicenseExpiresAt:now.Add(2*time.Hour).Unix()}
	sig, err := proof.SignOfflineGrant(g, priv)
	if err != nil { t.Fatal(err) }
	raw, err := proof.EncodeOfflineGrant(g, sig)
	if err != nil { t.Fatal(err) }
	accepted, err := CheckOfflineGrant(c, raw, proof.LicenseID{}, nonce, 0, provider, now)
	if err != nil || accepted != g { t.Fatalf("grant: %v", err) }
	if _, err := CheckOfflineGrant(c, raw, g.License, nonce, 2, provider, now); err != nil { t.Fatal(err) }
	// A stored grant and a locally entered card must select the same ID.
	// This does not substitute for server verification of the full hash.
	cardHash := proof.Digest{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}
	if got, err := CheckOfflineGrantForRevalidation(c, raw, g.License, cardHash, nonce, 2, provider, now); err != nil || got != g {
		t.Fatalf("same-license correlation: %v", err)
	}
	wrongCard := cardHash
	wrongCard[0] ^= 1
	for _, tc := range []struct {
		name string
		id proof.LicenseID
		hash proof.Digest
		revision uint64
	}{
		{"wrong card", g.License, wrongCard, 2},
		{"missing card", g.License, proof.Digest{}, 2},
		{"missing checkpoint", proof.LicenseID{}, cardHash, 2},
		{"zero revision", g.License, cardHash, 0},
		{"revision rollback", g.License, cardHash, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := CheckOfflineGrantForRevalidation(c, raw, tc.id, tc.hash, nonce, tc.revision, provider, now); err == nil || got != (proof.OfflineGrant{}) {
				t.Fatal("invalid revalidation context accepted")
			}
		})
	}
	if _, err := CheckOfflineGrantForRevalidation(c, raw, g.License, cardHash, nonce, 2, publicOnlyOfflineDevice{provider.Public()}, now); err == nil {
		t.Fatal("revalidation without device possession accepted")
	}
	if _, err := CheckOfflineGrantForRevalidation(c, raw, g.License, cardHash, nonce, 2, provider, time.Unix(g.ExpiresAt, 0)); err == nil {
		t.Fatal("expired bootstrap accepted for revalidation")
	}
	if _, err := CheckOfflineGrant(c, raw, g.License, nonce, 3, provider, now); err == nil { t.Fatal("revision rollback") }
	otherNonce := nonce; otherNonce[0] ^= 1
	if _, err := CheckOfflineGrant(c, raw, g.License, otherNonce, 0, provider, now); err == nil { t.Fatal("wrong request") }
	if _, err := CheckOfflineGrant(c, raw, g.License, nonce, 0, publicOnlyOfflineDevice{provider.Public()}, now); err == nil {
		t.Fatal("public key without private key accepted")
	}
	if _, _, err := CreateOfflineRequest(scope, publicOnlyOfflineDevice{provider.Public()}, now); err == nil {
		t.Fatal("unsigned request accepted")
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	if _, err := CheckOfflineGrant(c, raw, g.License, nonce, 0, other, now); err == nil { t.Fatal("copied grant accepted") }
}
