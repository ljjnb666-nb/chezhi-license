package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
	"chezhi.local/licenseprototype/internal/sdk"
)

func TestAutomaticOfflineLeaseBoundaries(t *testing.T) {
	now := time.Unix(1800000000, 0)
	scope := proof.Scope{Deployment: sha256.Sum256([]byte("automatic-lease-fixture")), Product: "chezhi"}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	raw, nonce, err := sdk.CreateOfflineRequest(scope, device, now)
	if err != nil { t.Fatal(err) }
	point := elliptic.Marshal(device.Curve, device.X, device.Y)
	claims := proof.Credential{
		Scope: scope, License: proof.LicenseID{1}, Device: sha256.Sum256(point),
		KeyID: sha256.Sum256(pub), Nonce: proof.Digest{2}, Revision: 7,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(5*time.Minute).Unix(),
	}
	sign := func(c proof.Credential) signedCredential {
		t.Helper()
		sig, e := proof.SignCredential(c, priv)
		if e != nil { t.Fatal(e) }
		return signedCredential{Claims:c, Signature:sig}
	}
	for _, expiry := range []int64{0, now.Add(2*time.Hour).Unix(), now.Add(14*24*time.Hour).Unix()} {
		c := claims
		c.LicenseExpiresAt = expiry
		online := sign(c)
		wire, e := buildAutomaticOfflineLease(online, raw, scope, priv, now.Add(time.Minute))
		if e != nil { t.Fatal(e) }
		g, sig, e := proof.ParseOfflineGrant(wire, scope)
		if e != nil { t.Fatal(e) }
		want := now.Add(7*24*time.Hour).Unix()
		if expiry != 0 && expiry < want { want = expiry }
		if g.IssuedAt != now.Unix() || g.ExpiresAt != want || g.LicenseExpiresAt != expiry ||
			g.Nonce != nonce || g.Revision != c.Revision || g.License != c.License || g.Device != c.Device {
			t.Fatal("incorrect lease binding or lifetime")
		}
		if e := proof.VerifyOfflineGrant(g, scope, c.License, c.Device, nonce, c.Revision, pub, sig, now); e != nil {
			t.Fatal(e)
		}
		if e := proof.VerifyOfflineGrant(g, scope, c.License, c.Device, nonce, c.Revision, pub, sig, time.Unix(want,0)); e != proof.ErrOfflineGrantExpired {
			t.Fatal("expired lease admitted",e)
		}
	}
	online := sign(claims)
	reject := func(label string, c signedCredential, request []byte, expected proof.Scope, key ed25519.PrivateKey, at time.Time) {
		t.Helper()
		if wire, e := buildAutomaticOfflineLease(c,request,expected,key,at); e == nil || len(wire) != 0 {
			t.Fatal("unexpected lease",label)
		}
	}
	reject("expired online decision",online,raw,scope,priv,now.Add(5*time.Minute))
	reject("future decision",online,raw,scope,priv,now.Add(-time.Second))
	wrong := scope; wrong.Product = "other"
	reject("scope mismatch",online,raw,wrong,priv,now)
	other, err := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err != nil { t.Fatal(err) }
	otherRaw, _, err := sdk.CreateOfflineRequest(scope,other,now)
	if err != nil { t.Fatal(err) }
	reject("wrong device",online,otherRaw,scope,priv,now)
	tampered := append([]byte(nil),raw...); tampered[len(tampered)-1] ^= 1
	reject("tampered request",online,tampered,scope,priv,now)
	oldRaw, _, err := sdk.CreateOfflineRequest(scope,device,now.Add(-24*time.Hour))
	if err != nil { t.Fatal(err) }
	reject("expired request",online,oldRaw,scope,priv,now)
	changed := online; changed.Claims.Revision++
	reject("tampered online decision",changed,raw,scope,priv,now)
	changed = online; changed.Signature = nil
	reject("missing online signature",changed,raw,scope,priv,now)
	same := claims; same.Nonce = nonce
	reject("reused online challenge nonce",sign(same),raw,scope,priv,now)
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	reject("wrong signer",online,raw,scope,wrongKey,now)
	reject("missing signer",online,raw,scope,nil,now)
}
