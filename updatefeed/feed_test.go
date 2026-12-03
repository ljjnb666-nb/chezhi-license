package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAcceptReplayScopeAndRevocation(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	feed := Catalog{Schema: Schema, Channel: "stable", Sequence: 1, Issued: now, Expires: now.Add(time.Hour),
		Release: &Release{Version: "2.10.0", Commit: strings.Repeat("1", 40), Policy: "normal", PackageSHA256: strings.Repeat("2", 64), PublisherSHA256: strings.Repeat("3", 64), Bytes: 4}}
	sign := func(c Catalog) ([]byte, []byte) { raw, _ := json.Marshal(c); return raw, ed25519.Sign(secret, raw) }
	raw, signature := sign(feed)
	keys := []ed25519.PublicKey{key}
	_, state, err := Accept(raw, signature, keys, "stable", Checkpoint{}, now)
	if err != nil || state.Sequence != 1 {
		t.Fatal(err)
	}
	if _, _, err := Accept(raw, signature, keys, "internal", Checkpoint{}, now); err == nil {
		t.Fatal("wrong channel")
	}
	if _, _, err := Accept(raw, signature, keys, "stable", state, now.Add(time.Hour)); err == nil {
		t.Fatal("expired catalog")
	}
	bad := append([]byte(nil), signature...)
	bad[0] ^= 1
	if _, _, err := Accept(raw, bad, keys, "stable", state, now); err == nil {
		t.Fatal("bad signature")
	}
	conflict := feed
	conflict.Release = nil
	a, b := sign(conflict)
	if _, _, err := Accept(a, b, keys, "stable", state, now); err == nil {
		t.Fatal("equivocation")
	}
	conflict.Sequence = 2
	a, b = sign(conflict)
	withdrawn, next, err := Accept(a, b, keys, "stable", state, now)
	if err != nil || withdrawn.Release != nil {
		t.Fatal("withdrawal rejected", err)
	}
	if _, _, err := Accept(raw, signature, keys, "stable", next, now); err == nil {
		t.Fatal("replayed withdrawn offer")
	}
	if ok, _ := IsNewer("2.10.0", "2.9.99"); !ok {
		t.Fatal("numeric update ordering")
	}
}

func TestPackageHashAndLength(t *testing.T) {
	r := Release{Bytes: 3, PackageSHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
	if err := r.VerifyPackage(bytes.NewBufferString("abc")); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"abcd", "abd", "ab"} {
		if r.VerifyPackage(bytes.NewBufferString(s)) == nil {
			t.Fatal("bad package accepted")
		}
	}
}

func TestSelfSignedPackageScope(t *testing.T) {
	catalogKey, catalogSecret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	packageKey, packageSecret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	release := Release{Version: "2.10.0", Commit: strings.Repeat("1", 40),
		Policy: "normal", PackageSHA256: strings.Repeat("2", 64), Bytes: 4}
	release.PackageSignature, err = SignPackageClaim("stable", release, packageSecret)
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{packageKey}
	if err := VerifyPackageClaim("stable", release, keys); err != nil {
		t.Fatal(err)
	}
	modified := []Release{release, release, release, release}
	modified[0].Version = "2.10.1"
	modified[1].Commit = strings.Repeat("3", 40)
	modified[2].PackageSHA256 = strings.Repeat("4", 64)
	modified[3].Bytes++
	for i, candidate := range modified {
		if VerifyPackageClaim("stable", candidate, keys) == nil {
			t.Fatalf("accepted modified package claim %d", i)
		}
	}
	if VerifyPackageClaim("internal", release, keys) == nil ||
		VerifyPackageClaim("stable", release, []ed25519.PublicKey{catalogKey}) == nil {
		t.Fatal("accepted a foreign channel or key")
	}

	catalog := Catalog{Schema: SelfSignedSchema, Channel: "stable", Sequence: 1,
		Issued: now, Expires: now.Add(time.Hour), Release: &release}
	check := func(schema string, state Checkpoint) (Checkpoint, error) {
		t.Helper()
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		_, next, err := AcceptForSchema(raw, ed25519.Sign(catalogSecret, raw),
			[]ed25519.PublicKey{catalogKey}, schema, "stable", state, now)
		return next, err
	}
	state, err := check(SelfSignedSchema, Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := check(Schema, Checkpoint{}); err == nil {
		t.Fatal("commercial selection accepted a self-signed catalog")
	}
	release.PublisherSHA256 = strings.Repeat("5", 64)
	if _, err := check(SelfSignedSchema, Checkpoint{}); err == nil {
		t.Fatal("self-signed schema accepted both proofs")
	}
	release.PackageSignature = ""
	catalog.Schema = Schema
	if _, err := check(SelfSignedSchema, Checkpoint{}); err == nil {
		t.Fatal("self-signed selection accepted a commercial catalog")
	}
	if _, err := check(Schema, Checkpoint{}); err != nil {
		t.Fatal(err)
	}
	catalog.Schema, catalog.Release, catalog.Sequence = SelfSignedSchema, nil, 2
	withdrawn, err := check(SelfSignedSchema, state)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Sequence = 1
	if _, err := check(SelfSignedSchema, withdrawn); err == nil {
		t.Fatal("accepted a catalog older than the withdrawal")
	}
}

func TestSelfSignedRecoveryBindsBothKeyRings(t *testing.T) {
	authority, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	catalog := ed25519.PublicKey(bytes.Repeat([]byte{1}, ed25519.PublicKeySize))
	setup := ed25519.PublicKey(bytes.Repeat([]byte{2}, ed25519.PublicKeySize))
	grant := RecoveryGrant{Schema: SelfSignedRecoverySchema, Channel: "internal", Epoch: 2, Floor: 40,
		CatalogKeys: []string{hex.EncodeToString(catalog)}, PackageKeys: []string{hex.EncodeToString(setup)}}
	check := func(schema string, key ed25519.PublicKey) error {
		raw, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		var packages []ed25519.PublicKey
		if key != nil {
			packages = []ed25519.PublicKey{key}
		}
		_, _, err = VerifyRecoveryForSchema(raw, ed25519.Sign(secret, raw), authority,
			schema, "internal", 40, []ed25519.PublicKey{catalog}, packages)
		return err
	}
	if err := check(SelfSignedSchema, setup); err != nil {
		t.Fatal(err)
	}
	if check(Schema, nil) == nil || check(SelfSignedSchema, nil) == nil {
		t.Fatal("accepted recovery across scopes or without a package key")
	}
	grant.PackageKeys[0] = hex.EncodeToString(catalog)
	if check(SelfSignedSchema, setup) == nil || check(SelfSignedSchema, catalog) == nil {
		t.Fatal("accepted a replaced or reused package key")
	}
}
