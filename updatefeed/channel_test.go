package updatefeed

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestPublicAnnualCatalogWindow(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2028, time.February, 29, 12, 30, 0, 0, time.UTC)
	end := time.Date(2029, time.February, 28, 12, 30, 0, 0, time.UTC)
	if !PublicExpiry(issued).Equal(end) {
		t.Fatal("incorrect leap-day clamp")
	}
	catalog := Catalog{Schema: SelfSignedSchema, Channel: PublicStable, Sequence: 1, Issued: issued, Expires: end}
	check := func(at time.Time, want bool) {
		t.Helper()
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = AcceptForSchema(raw, ed25519.Sign(key, raw), []ed25519.PublicKey{pub}, catalog.Schema, catalog.Channel, Checkpoint{}, at)
		if (err == nil) != want {
			t.Fatalf("at %s want accepted %t: %v", at, want, err)
		}
	}
	check(issued.Add(-time.Nanosecond), false)
	check(issued, true)
	check(end.Add(-time.Nanosecond), true)
	check(end, false)
	catalog.Expires = end.AddDate(0, 0, 1)
	check(issued, false)
	catalog.Channel, catalog.Expires = "stable", issued.Add(6*24*time.Hour)
	check(issued, true)
	check(catalog.Expires, false)
	catalog.Expires = end
	check(issued, false)
}
