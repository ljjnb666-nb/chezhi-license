package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWatchAndPlanRenewal(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keys := write("catalog-keys.hex", []byte(hex.EncodeToString(pub)))
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	active := updatefeed.Catalog{
		Schema: updatefeed.Schema, Channel: "internal", Sequence: 22, Issued: now.Add(-time.Hour), Expires: now.Add(72 * time.Hour),
		Release: &updatefeed.Release{
			Version: "1.2.3", Commit: strings.Repeat("a", 40), Notes: "same build and policy", Policy: "recommended",
			PackageSHA256: strings.Repeat("b", 64), PublisherSHA256: strings.Repeat("c", 64), Bytes: 1024, RolloutPercent: 20,
		},
	}
	raw, err := json.Marshal(active)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	digestHex := hex.EncodeToString(digest[:])
	signature := ed25519.Sign(private, raw)
	wire := func(sig []byte) []byte {
		t.Helper()
		body, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": sig})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := wire(signature)
	local := write("envelope.json", body)
	signature[0] ^= 1
	corrupt := write("bad-signature.json", wire(signature))
	client := &http.Client{CheckRedirect: refuseRedirect, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != catalogOrigin+"/internal/catalog-envelope.json" || req.Header.Get("Cache-Control") != "no-cache" {
			t.Fatalf("unexpected fixed catalog request: %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	for _, tc := range []struct {
		name   string
		offset time.Duration
		code   int
		status string
	}{
		{"current", 0, 0, updatefeed.CatalogCurrent},
		{"warning boundary", 24 * time.Hour, 2, updatefeed.CatalogExpiring},
		{"expiry boundary", 72 * time.Hour, 3, updatefeed.CatalogExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code, err := run([]string{"watch", "-channel", "internal", "-keys", keys, "-floor", "22", "-digest", digestHex}, &out, client, now.Add(tc.offset))
			var state updatefeed.CatalogWatch
			if err != nil || code != tc.code || json.Unmarshal(out.Bytes(), &state) != nil || state.Status != tc.status ||
				state.Withdrawn || state.Sequence != active.Sequence || state.CatalogSHA256 != digestHex {
				t.Fatalf("unexpected watch result: %d %v %s", code, err, out.String())
			}
		})
	}
	for _, extra := range [][]string{
		{"-floor", "23", "-envelope", local},
		{"-floor", "22", "-envelope", local, "-digest", strings.Repeat("e", 64)},
		{"-floor", "22", "-envelope", corrupt},
	} {
		args := append([]string{"watch", "-channel", "internal", "-keys", keys}, extra...)
		if code, err := run(args, io.Discard, client, now); code != 1 || err == nil {
			t.Fatalf("invalid input accepted: %d %v", code, err)
		}
	}
	for _, mode := range []string{"tampered-envelope", "withdrawn"} {
		t.Run(mode, func(t *testing.T) {
			var wire []byte
			if mode == "withdrawn" {
				withdrawn := active
				withdrawn.Release = nil
				withdrawn.Sequence++
				raw, _ := json.Marshal(withdrawn)
				wire, _ = json.Marshal(map[string][]byte{"catalog": raw, "signature": ed25519.Sign(private, raw)})
			} else {
				wire, err = os.ReadFile(corrupt)
				if err != nil {
					t.Fatal(err)
				}
			}
			var requests int
			transport := &http.Client{CheckRedirect: refuseRedirect, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				requests++
				if !strings.HasSuffix(req.URL.Path, "/catalog-envelope.json") {
					t.Fatal("untrusted or withdrawn catalog reached package download")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(wire))}, nil
			})}
			code, err := run([]string{"watch", "-channel", "internal", "-keys", keys,
				"-floor", "22", "-digest", digestHex, "-probe-package"}, io.Discard, transport, now)
			if code != 1 || err == nil || requests != 1 {
				t.Fatalf("unexpected probe denial: %d %v (requests: %d)", code, err, requests)
			}
		})
	}
	var out bytes.Buffer
	renew := []string{"plan-renewal", "-channel", "internal", "-keys", keys, "-envelope", local, "-digest", digestHex, "-lifetime", "168h"}
	at := now.Add(73 * time.Hour)
	code, err := run(renew, &out, client, at)
	var next updatefeed.Catalog
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &next) != nil || next.Release == nil ||
		*next.Release != *active.Release || next.Sequence != active.Sequence+1 || !next.Issued.Equal(at) ||
		!next.Expires.Equal(at.Add(168*time.Hour)) {
		t.Fatalf("bad renewal plan: %d %v %s", code, err, out.String())
	}
	if code, err := run(renew, io.Discard, client, now.Add(-2*time.Hour)); code != 1 || err == nil {
		t.Fatalf("future publication accepted: %d %v", code, err)
	}
}

func TestRejectRedirectAndOversize(t *testing.T) {
	var requests int
	client := &http.Client{CheckRedirect: refuseRedirect, Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{
			StatusCode: 302, Header: http.Header{"Location": []string{"https://outside.invalid/"}},
			Body: io.NopCloser(strings.NewReader("")),
		}, nil
	})}
	if _, err := fetchCatalog(client, updatefeed.Schema, "stable"); err == nil || requests != 1 {
		t.Fatalf("redirect accepted: %v (%d requests)", err, requests)
	}
	if _, err := readBounded(strings.NewReader(strings.Repeat("x", envelopeLimit+1)), envelopeLimit); err == nil {
		t.Fatal("oversize accepted")
	}
}
