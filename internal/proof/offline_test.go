package proof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
	"time"
)

func offlineFixture(t *testing.T) (OfflineRequest, []byte, OfflineGrant, ed25519.PublicKey, ed25519.PrivateKey, time.Time) {
	t.Helper()
	now := time.Unix(1800000000, 0)
	scope := Scope{Deployment: sha256.Sum256([]byte("offline-test")), Product: "chezhi"}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	point := elliptic.Marshal(elliptic.P256(), device.X, device.Y)
	q, err := NewOfflineRequest(scope, point, now)
	if err != nil { t.Fatal(err) }
	transcript, err := q.Transcript()
	if err != nil { t.Fatal(err) }
	digest := sha256.Sum256(transcript)
	r, s, err := ecdsa.Sign(rand.Reader, device, digest[:])
	if err != nil { t.Fatal(err) }
	half := new(big.Int).Rsh(new(big.Int).Set(device.Params().N), 1)
	if s.Cmp(half) > 0 { s.Sub(device.Params().N, s) }
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	g := OfflineGrant{Scope: scope, License: LicenseID{1}, Device: sha256.Sum256(point),
		KeyID: sha256.Sum256(pub), Nonce: q.Nonce, Revision: 2, IssuedAt: now.Unix(),
		ExpiresAt: now.Add(OfflineGrantTTL).Unix(), LicenseExpiresAt: now.Add(30*24*time.Hour).Unix()}
	return q, signature, g, pub, priv, now
}

func TestOfflineRequestRoundTrip(t *testing.T) {
	q, sig, _, _, _, now := offlineFixture(t)
	raw, err := EncodeOfflineRequest(q, sig)
	if err != nil { t.Fatal(err) }
	parsed, signed, err := ParseOfflineRequest(raw, q.Scope)
	if err != nil || parsed != q { t.Fatalf("parse: %v", err) }
	if err := VerifyOfflineRequest(parsed, q.Scope, signed, now); err != nil { t.Fatal(err) }
	if VerifyOfflineRequest(q, q.Scope, sig, now.Add(OfflineRequestTTL)) == nil { t.Fatal("expired request") }
	if VerifyOfflineRequest(q, q.Scope, sig, now.Add(-time.Second)) == nil { t.Fatal("future request") }
	other := q.Scope; other.Product = "other"
	if VerifyOfflineRequest(q, other, sig, now) == nil { t.Fatal("cross scope") }
	if _, _, err := ParseOfflineRequest(append(raw, 0), q.Scope); err == nil { t.Fatal("trailing data") }
	if _, _, err := ParseOfflineRequest(raw[:len(raw)-1], q.Scope); err == nil { t.Fatal("truncated data") }
	changed := q; changed.Nonce[0] ^= 1
	if VerifyOfflineRequest(changed, q.Scope, sig, now) == nil { t.Fatal("changed nonce") }
	high := append([]byte(nil), sig...)
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(elliptic.P256().Params().N, s).FillBytes(high[32:])
	if VerifyOfflineRequest(q, q.Scope, high, now) == nil { t.Fatal("noncanonical high-S") }
}

func TestOfflineGrantRoundTripAndBoundaries(t *testing.T) {
	q, _, g, pub, priv, now := offlineFixture(t)
	sig, err := SignOfflineGrant(g, priv)
	if err != nil { t.Fatal(err) }
	raw, err := EncodeOfflineGrant(g, sig)
	if err != nil { t.Fatal(err) }
	parsed, signed, err := ParseOfflineGrant(raw, g.Scope)
	if err != nil || parsed != g { t.Fatalf("parse: %v", err) }
	verify := func(x OfflineGrant, signature []byte, when time.Time) error {
		return VerifyOfflineGrant(x, g.Scope, g.License, g.Device, q.Nonce, g.Revision, pub, signature, when)
	}
	if err := verify(parsed, signed, now); err != nil { t.Fatal(err) }
	if err := verify(g, sig, now.Add(OfflineGrantTTL-time.Second)); err != nil { t.Fatal(err) }
	if verify(g, sig, now.Add(OfflineGrantTTL)) != ErrOfflineGrantExpired { t.Fatal("expired grant status") }
	if verify(g, sig, now.Add(-time.Second)) != ErrOfflineGrantClock { t.Fatal("future grant status") }
	invalidSignature := append([]byte(nil), sig...)
	invalidSignature[0] ^= 1
	if verify(g, invalidSignature, now.Add(OfflineGrantTTL)) != ErrInvalid { t.Fatal("untrusted expiry was reported as signed") }
	if _, _, err := ParseOfflineGrant(append(raw, 0), g.Scope); err == nil { t.Fatal("trailing data") }
	if _, _, err := ParseOfflineGrant(raw[:len(raw)-1], g.Scope); err == nil { t.Fatal("truncated data") }

	// Even correctly signed claims may not cross device, scope, request or
	// existing license contexts, nor roll revision back.
	cases := map[string]func(*OfflineGrant){
		"device": func(x *OfflineGrant) { x.Device[0] ^= 1 },
		"nonce": func(x *OfflineGrant) { x.Nonce[0] ^= 1 },
		"license": func(x *OfflineGrant) { x.License[0] ^= 2 },
		"scope": func(x *OfflineGrant) { x.Scope.Product = "other" },
		"revision": func(x *OfflineGrant) { x.Revision-- },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			x := g; change(&x)
			signed, err := SignOfflineGrant(x, priv)
			if err != nil { t.Fatal(err) }
			if verify(x, signed, now) == nil { t.Fatal("accepted mismatched grant") }
		})
	}
	x := g; x.ExpiresAt--
	if verify(x, sig, now) == nil { t.Fatal("tampered expiry") }
	x = g; x.ExpiresAt++
	if _, err := SignOfflineGrant(x, priv); err == nil { t.Fatal("excess TTL") }
	x = g; x.LicenseExpiresAt = g.ExpiresAt-1
	if _, err := SignOfflineGrant(x, priv); err == nil { t.Fatal("past card expiry") }
	x = g; x.LicenseExpiresAt = 0
	if _, err := SignOfflineGrant(x, priv); err != nil { t.Fatal("bounded perpetual card grant", err) }
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	if VerifyOfflineGrant(g, g.Scope, g.License, g.Device, q.Nonce, 2, other, sig, now) == nil { t.Fatal("wrong trust root") }
	bad := append([]byte(nil), priv...); bad[63] ^= 1
	if _, err := SignOfflineGrant(g, bad); err == nil { t.Fatal("inconsistent private key") }

	// The existing online signature domain must not authorize a bootstrap
	// grant, even if all common fields and signing keys match.
	online := Credential{Scope:g.Scope, License:g.License, Device:g.Device, KeyID:g.KeyID, Nonce:g.Nonce,
		Revision:g.Revision, IssuedAt:g.IssuedAt, ExpiresAt:now.Add(5*time.Minute).Unix(), LicenseExpiresAt:g.LicenseExpiresAt}
	onlineSig, err := SignCredential(online, priv)
	if err != nil { t.Fatal(err) }
	x = g; x.ExpiresAt = online.ExpiresAt
	if verify(x, onlineSig, now) == nil { t.Fatal("online proof reused as offline grant") }
	offlineSig, err := SignOfflineGrant(x, priv)
	if err != nil { t.Fatal(err) }
	if VerifyCredential(online, online.Scope, online.License, online.Device, pub, offlineSig, now) == nil { t.Fatal("offline grant reused as online proof") }
}

func FuzzParseOfflineWire(f *testing.F) {
	scope := Scope{Deployment: Digest{1}, Product:"chezhi"}
	f.Add([]byte{})
	f.Add([]byte(offlineGrantDomain))
	f.Add(make([]byte, 400))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _ = ParseOfflineRequest(raw, scope)
		_, _, _ = ParseOfflineGrant(raw, scope)
	})
}
