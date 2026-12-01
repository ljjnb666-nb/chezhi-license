package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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
