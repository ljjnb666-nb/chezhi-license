//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestManagedReleaseCompose(t *testing.T) {
	phase := os.Getenv("CHEZHI_TEST_RELEASE_PHASE")
	if phase == "" {
		t.Skip("requires isolated Compose mounts")
	}
	now := time.Now().UTC()
	release := updatefeed.Release{Version: "1.2.3", Commit: strings.Repeat("a", 40), Policy: "normal", Bytes: 64, PackageSHA256: strings.Repeat("b", 64)}
	storage := configuredReleaseStorage()
	if phase == "seed" {
		write := func(name string, body []byte) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(cloudReleaseInputs, name), body, 0600); err != nil {
				t.Fatal(err)
			}
		}
		catalogPub, catalogKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		setupPub, setupKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		approvalPub, approvalKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := updatefeed.SignPackageClaim("stable", release, setupKey)
		if err != nil {
			t.Fatal(err)
		}
		release.PackageSignature = claim
		write("catalog-public-key.hex", []byte(hex.EncodeToString(catalogPub)))
		write("setup-public-key.hex", []byte(hex.EncodeToString(setupPub)))
		pkcs8, err := x509.MarshalPKCS8PrivateKey(approvalKey)
		if err != nil {
			t.Fatal(err)
		}
		write("approval-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
		pkix, err := x509.MarshalPKIXPublicKey(approvalPub)
		if err != nil {
			t.Fatal(err)
		}
		write("approval-public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}))
		write("publication-audience.txt", []byte(strings.Repeat("a", 32)+"/test-releases"))
		raw, err := json.Marshal(updatefeed.Catalog{Schema: updatefeed.SelfSignedSchema, Channel: "stable", Sequence: 8, Issued: now.Add(-time.Minute), Expires: now.Add(time.Hour), Release: &release})
		if err != nil {
			t.Fatal(err)
		}
		good, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": ed25519.Sign(catalogKey, raw)})
		if err != nil {
			t.Fatal(err)
		}
		write("stable.envelope.json", good)
		write("internal.envelope.json", good)
		write("public-stable.envelope.json", good)
		return
	}
	if phase == "corrupt" {
		if err := os.WriteFile(filepath.Join(cloudReleaseInputs, "stable.envelope.json"), []byte("invalid"), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	rows := releaseStorageEntries(storage, now, "", 1)
	if len(rows) != 2 {
		t.Fatalf("channels=%d", len(rows))
	}
	stable := rows[0]
	switch phase {
	case "disabled", "empty", "damaged":
		want := map[string]string{"disabled": "source_unavailable", "empty": "source_empty", "damaged": "no_verified_catalog"}[phase]
		if stable.Status != want || stable.DraftEnabled || stable.Release != nil {
			t.Fatalf("want %s, got %s", want, stable.Status)
		}
		return
	}
	if stable.Status != "valid" || stable.Sequence != 8 || rows[1].Status != "no_verified_catalog" ||
		clientVersionGroups(rows)[0].Tracks[0].Sources[1].Status != "source_pending" {
		t.Fatalf("catalog: %+v", rows)
	}
	if _, err := os.OpenFile(filepath.Join(storage.input, "stable.envelope.json"), os.O_WRONLY, 0); err == nil {
		t.Fatal("trusted inputs writable")
	}
	g := newAdminGateway(Web{testStore(t), "bootstrap", "root", "127.0.0.1:12345"})
	g.owner = new(ownerCredential)
	*g.owner = deriveOwnerCredential("isolated-test-password")
	owner := adminSession{name: "admin", role: "owner", csrf: "fixture-token"}
	form := url.Values{"csrf": {owner.csrf}, "channel": {"stable"}, "action": {"save"}, "revision": {"0"},
		"version": {release.Version}, "commit": {release.Commit}, "policy": {release.Policy}, "current_password": {"isolated-test-password"}}
	post := func(session adminSession) int {
		response := httptest.NewRecorder()
		g.handleReleaseDraftStorage(response, releaseDraftTestRequest(g, form), session, storage)
		return response.Code
	}
	switch phase {
	case "readonly", "state-readonly":
		if stable.DraftEnabled || post(owner) != http.StatusServiceUnavailable {
			t.Fatal("write capability exposed")
		}
	case "write":
		denied := owner
		denied.role = "viewer"
		if !stable.DraftEnabled || stable.ReviewEnabled || post(denied) != http.StatusForbidden {
			t.Fatal("initial capability/role")
		}
		var wg sync.WaitGroup
		outcomes := make(chan int, 2)
		for range 2 {
			wg.Add(1)
			go func() { defer wg.Done(); outcomes <- post(owner) }()
		}
		wg.Wait()
		a, b := <-outcomes, <-outcomes
		if a+b != http.StatusSeeOther+http.StatusConflict {
			t.Fatalf("concurrent revisions %d/%d", a, b)
		}
		draft := releaseStorageEntries(storage, now, "", 1)[0]
		if !draft.ReviewEnabled {
			t.Fatal("eligible review disabled")
		}
		form.Set("action", "review")
		form.Set("revision", "1")
		form.Set("manifest_digest", draft.Digest)
		if got := post(owner); got != http.StatusSeeOther {
			t.Fatalf("review status=%d", got)
		}
	case "reopen", "restored":
		if stable.ReviewEnabled != (phase == "reopen") {
			t.Fatal("restored custody capability differs")
		}
		if stable.Draft == nil || stable.Draft.Revision != 2 || stable.History == nil ||
			len(stable.History.Rows) != 2 || stable.History.Rows[0].Sequence != 8 || stable.History.Rows[0].Receipt {
			t.Fatal("revision or separate receipt status lost")
		}
	default:
		t.Fatal("unknown fixture phase")
	}
}
