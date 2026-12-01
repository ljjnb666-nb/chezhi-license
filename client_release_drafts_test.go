package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestClientReleaseDraftRequiresOwnerCSRFOriginAndPassword(t *testing.T) {
	g := newAdminGateway(Web{testStore(t), "bootstrap", "root", "127.0.0.1:12345"})
	g.owner = new(ownerCredential)
	*g.owner = deriveOwnerCredential("isolated-test-password")
	owner := adminSession{name: "admin", role: "owner", csrf: "fixture-token"}
	for _, tc := range []struct {
		role, csrf, origin, password string
	}{
		{"viewer", owner.csrf, "http://" + g.w.host, "isolated-test-password"},
		{"owner", "wrong", "http://" + g.w.host, "isolated-test-password"},
		{"owner", owner.csrf, "https://untrusted.invalid", "isolated-test-password"},
		{"owner", owner.csrf, "http://" + g.w.host, "incorrect"},
	} {
		session := owner
		session.role = tc.role
		form := url.Values{"csrf": {tc.csrf}, "channel": {"internal"}, "action": {"save"}, "revision": {"0"}, "current_password": {tc.password}}
		r := releaseDraftTestRequest(g, form)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		g.handleReleaseDraft(w, r, session, t.TempDir())
		if w.Code != http.StatusForbidden {
			t.Fatalf("draft form bypass received HTTP %d", w.Code)
		}
	}
}

func releaseDraftTestRequest(g *adminGateway, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://"+g.w.host+"/?view=client-releases", strings.NewReader(form.Encode()))
	r.Header.Set("Origin", "http://"+g.w.host)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestClientReleaseDraftSaveReviewAndConflict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Termux draft storage uses POSIX permission bits")
	}
	t.Setenv("HOME", t.TempDir())
	root := clientReleaseRoot()
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	g := newAdminGateway(Web{testStore(t), "bootstrap", "root", "127.0.0.1:12345"})
	g.owner = new(ownerCredential)
	*g.owner = deriveOwnerCredential("isolated-test-password")
	owner := adminSession{name: "admin", role: "owner", csrf: "fixture-token", expiry: time.Now().Add(time.Hour)}
	id := strings.Repeat("a", 64)
	g.sessions[id] = owner
	form := url.Values{"csrf": {owner.csrf}, "channel": {"internal"}, "action": {"save"}, "revision": {"0"},
		"version": {"1.2.3"}, "commit": {strings.Repeat("b", 40)}, "notes": {"Fixture notes"},
		"policy": {"recommended"}, "current_password": {"isolated-test-password"}}
	post := func() int {
		r := releaseDraftTestRequest(g, form)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	if status := post(); status != http.StatusSeeOther {
		t.Fatalf("save draft: %d", status)
	}
	if status := post(); status != http.StatusConflict {
		t.Fatalf("stale edit: %d", status)
	}
	draft, err := readReleaseDraft(root, "internal")
	if err != nil || draft.Revision != 1 || draft.Actor != "admin" || draft.ManifestDigest != "" {
		t.Fatalf("saved draft: %+v %v", draft, err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	catalog := updatefeed.Catalog{Schema: updatefeed.Schema, Channel: "internal", Sequence: 17, Issued: now, Expires: now.Add(time.Hour),
		Release: &updatefeed.Release{Version: draft.Version, Commit: draft.Commit, Notes: draft.Notes, Policy: draft.Policy,
			Bytes: 12, PackageSHA256: strings.Repeat("c", 64), PublisherSHA256: strings.Repeat("d", 64)}}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, raw)
	envelope, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": sig})
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"internal.envelope.json": envelope, "catalog-public-key.hex": []byte(hex.EncodeToString(pub))} {
		if err := os.WriteFile(filepath.Join(root, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, pinned, err := updatefeed.Accept(raw, sig, []ed25519.PublicKey{pub}, "internal", updatefeed.Checkpoint{}, now)
	if err != nil {
		t.Fatal(err)
	}
	form.Set("action", "review")
	form.Set("revision", "1")
	form.Set("manifest_digest", strings.Repeat("a", 64))
	if status := post(); status != http.StatusConflict {
		t.Fatalf("wrong signed digest: %d", status)
	}
	form.Set("manifest_digest", pinned.CatalogSHA256)
	if status := post(); status != http.StatusSeeOther {
		t.Fatalf("review: %d", status)
	}
	reviewed, err := readReleaseDraft(root, "internal")
	if err != nil || reviewed.Revision != 2 || reviewed.ManifestDigest != pinned.CatalogSHA256 {
		t.Fatalf("reviewed draft: %+v %v", reviewed, err)
	}
	if err := appendReleaseDraft(root, "internal", reviewed); !errors.Is(err, errDraftConflict) {
		t.Fatalf("existing review could be replaced: %v", err)
	}
}
