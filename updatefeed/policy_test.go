package updatefeed

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignedOfferPolicyAndStableCohorts(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	release := &Release{Version: "1.4.0", Commit: strings.Repeat("a", 40), Policy: "recommended",
		PackageSHA256: strings.Repeat("b", 64), PublisherSHA256: strings.Repeat("c", 64), Bytes: 32}
	catalog := Catalog{Schema: Schema, Channel: "internal", Sequence: 99, Issued: now, Expires: now.Add(time.Hour), Release: release}
	verify := func(checkpoint Checkpoint) (Catalog, Checkpoint, error) {
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		return Accept(raw, ed25519.Sign(signer, raw), []ed25519.PublicKey{key}, "internal", checkpoint, now)
	}
	release.RolloutPercent = 20
	pilot, saved, err := verify(Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	release.RolloutPercent = 75
	catalog.Sequence++
	growing, saved, err := verify(saved)
	if err != nil {
		t.Fatal(err)
	}
	var earlier, later int
	for i := range 256 {
		var cohort [32]byte
		cohort[0] = byte(i)
		p, err := EvaluateOffer(pilot, "1.0.0", cohort)
		if err != nil {
			t.Fatal(err)
		}
		g, err := EvaluateOffer(growing, "1.0.0", cohort)
		if err != nil || p.Required || g.Required || (p.Eligible && !g.Eligible) {
			t.Fatalf("rollout expansion broke enrollment: %+v %+v %v", p, g, err)
		}
		if p.Eligible {
			earlier++
		}
		if g.Eligible {
			later++
		}
	}
	if earlier == 0 || later <= earlier || later == 256 {
		t.Fatalf("expected distinct partial cohorts: %d %d", earlier, later)
	}
	release.MinimumVersion = "1.3.0"
	catalog.Sequence++
	if _, _, err := verify(saved); err == nil {
		t.Fatal("partially released mandatory update accepted")
	}
	release.RolloutPercent = 100
	required, saved, err := verify(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		installed string
		want      OfferPolicy
	}{
		{"1.2.9", OfferPolicy{Eligible: true, Required: true}},
		{"1.3.0", OfferPolicy{Eligible: true}},
		{"1.4.0", OfferPolicy{}},
	} {
		actual, err := EvaluateOffer(required, item.installed, [32]byte{})
		if err != nil || actual != item.want {
			t.Fatalf("installed %s: %+v %v", item.installed, actual, err)
		}
	}
	release.MinimumVersion = "1.4.1"
	catalog.Sequence++
	if _, _, err := verify(saved); err == nil {
		t.Fatal("minimum version above the available release accepted")
	}
	catalog.Release = nil
	withdrawn, _, err := verify(saved)
	if err != nil {
		t.Fatal(err)
	}
	if decision, err := EvaluateOffer(withdrawn, "1.0.0", [32]byte{}); err != nil || decision != (OfferPolicy{}) {
		t.Fatal("withdrawal still requires an update", decision, err)
	}
}
