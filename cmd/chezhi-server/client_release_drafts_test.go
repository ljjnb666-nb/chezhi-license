package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	for _, schema := range []string{updatefeed.Schema, updatefeed.SelfSignedSchema} {
		t.Run(schema, func(t *testing.T) { testClientReleaseDraftSaveReviewAndConflict(t, schema) })
	}
}

func testClientReleaseDraftSaveReviewAndConflict(t *testing.T, schema string) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CHEZHI_WINDOWS_UPDATE_SCOPE", "")
	if schema == updatefeed.SelfSignedSchema {
		t.Setenv("CHEZHI_WINDOWS_UPDATE_SCOPE", schema)
	}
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
		"policy": {"recommended"}, "rollout_percent": {"25"}, "current_password": {"isolated-test-password"}}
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
	if err != nil || draft.Revision != 1 || draft.Actor != "admin" || draft.ManifestDigest != "" || draft.RolloutPercent != 25 {
		t.Fatalf("saved draft: %+v %v", draft, err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	catalog := updatefeed.Catalog{Schema: schema, Channel: "internal", Sequence: 17, Issued: now, Expires: now.Add(time.Hour),
		Release: &updatefeed.Release{Version: draft.Version, Commit: draft.Commit, Notes: draft.Notes, Policy: draft.Policy,
			RolloutPercent: draft.RolloutPercent, Bytes: 12, PackageSHA256: strings.Repeat("c", 64), PublisherSHA256: strings.Repeat("d", 64)}}
	if schema == updatefeed.SelfSignedSchema {
		setupPublic, setupKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		catalog.Release.PublisherSHA256 = ""
		catalog.Release.PackageSignature, err = updatefeed.SignPackageClaim("internal", *catalog.Release, setupKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "setup-public-key.hex"), []byte(hex.EncodeToString(setupPublic)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, raw)
	envelope, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": sig})
	if err != nil {
		t.Fatal(err)
	}
	_, reviewKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(reviewKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"internal.envelope.json":   envelope,
		"catalog-public-key.hex":   []byte(hex.EncodeToString(pub)),
		"approval-key.pem":         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"publication-audience.txt": []byte(strings.Repeat("a", 32) + "/test-releases"),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, pinned, err := updatefeed.AcceptForSchema(raw, sig, []ed25519.PublicKey{pub}, schema, "internal", updatefeed.Checkpoint{}, now)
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
	if err != nil || reviewed.Revision != 2 || reviewed.ManifestDigest != pinned.CatalogSHA256 || reviewed.Approval == "" || reviewed.Withdrawal {
		t.Fatalf("reviewed draft: %+v %v", reviewed, err)
	}
	if err := appendReleaseDraft(root, "internal", reviewed); !errors.Is(err, errDraftConflict) {
		t.Fatalf("existing review could be replaced: %v", err)
	}
	nextPub, nextKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicFile := hex.EncodeToString(pub) + "\n" + hex.EncodeToString(nextPub) + "\n"
	if err := os.WriteFile(filepath.Join(root, "catalog-public-key.hex"), []byte(publicFile), 0600); err != nil {
		t.Fatal(err)
	}
	catalog.Sequence++
	catalog.Release = nil
	raw, err = json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	sig = ed25519.Sign(nextKey, raw)
	envelope, err = json.Marshal(map[string][]byte{"catalog": raw, "signature": sig})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal.envelope.json"), envelope, 0600); err != nil {
		t.Fatal(err)
	}
	_, pinned, err = updatefeed.AcceptForSchema(raw, sig, []ed25519.PublicKey{nextPub}, schema, "internal", updatefeed.Checkpoint{}, now)
	if err != nil {
		t.Fatal(err)
	}
	form.Set("action", "review-withdrawal")
	form.Set("revision", "2")
	form.Set("manifest_digest", pinned.CatalogSHA256)
	if status := post(); status != http.StatusSeeOther {
		t.Fatalf("review withdrawal: %d", status)
	}
	withdrawn, err := readReleaseDraft(root, "internal")
	if err != nil || withdrawn.Revision != 3 || !withdrawn.Withdrawal || withdrawn.Approval == "" {
		t.Fatalf("reviewed withdrawal: %+v %v", withdrawn, err)
	}

	publicDER, err := x509.MarshalPKIXPublicKey(reviewKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "approval-public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0600); err != nil {
		t.Fatal(err)
	}
	putReceipt := func(revision uint64, receipt updatefeed.PublishResult) {
		t.Helper()
		raw, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, releaseReceiptName("internal", revision)), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	putReceipt(2, updatefeed.PublishResult{Channel: "internal", Revision: 2, Sequence: 17, Digest: reviewed.ManifestDigest})
	putReceipt(3, updatefeed.PublishResult{Channel: "internal", Revision: 3, Sequence: 18, Digest: reviewed.ManifestDigest, Withdraw: true})
	history := readClientReleaseHistory(root, "internal", now.Add(2*time.Hour))
	if history == nil || history.Retained != 3 || len(history.Rows) != 3 ||
		history.Rows[0].Event != "已审核撤回" || history.Rows[0].Receipt || history.Rows[0].Sequence != 18 ||
		history.Rows[1].Event != "已审核发布" || !history.Rows[1].Receipt ||
		history.Rows[2].Event != "保存草稿" {
		t.Fatalf("unexpected signed history: %+v", history)
	}
	var rendered strings.Builder
	if err := page.Execute(&rendered, View{Section: "client-releases", Principal: Principal{Role: "owner"},
		ClientReleases: []clientReleaseView{{Channel: "internal", History: history}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered.String(), "已登记") || strings.Contains(rendered.String(), reviewed.Approval) {
		t.Fatal("history did not show the matched receipt or exposed the raw approval")
	}
}

func TestPostgresClientReleaseDraftRejectsRevokedSharedSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Termux draft storage uses POSIX permission bits")
	}
	store, _ := postgresFixture(t)
	pgInitialize(t, store)
	ctx := context.Background()
	const password = "isolated test owner password"
	if err := store.pg.initializeOwner(ctx, password); err != nil {
		t.Fatal(err)
	}
	g := newAdminGateway(Web{store, "", "fixture-root", "127.0.0.1:12345"})
	if g.loadErr != nil {
		t.Fatal(g.loadErr)
	}
	token := randomToken()
	if err := store.pg.createSharedSession(ctx, "", token, "admin", "owner", g.revisions["admin"]); err != nil {
		t.Fatal(err)
	}
	owner, err := store.pg.sharedSession(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	ctx = context.WithValue(ctx, accountRevisionKey{}, g.accountRevision)
	ctx = context.WithValue(ctx, sharedSessionKey{}, digestSecret(token))
	origin := "http://" + g.w.host
	ctx = context.WithValue(ctx, serverRequestKey{}, serverRequest{config: &serverConfig{origin: origin}})
	form := url.Values{"csrf": {owner.csrf}, "action": {"save"}, "channel": {"internal"}, "revision": {"0"},
		"current_password": {password}, "version": {"1.0.0"}, "commit": {strings.Repeat("a", 40)}, "policy": {"normal"}}
	call := func() int {
		w := httptest.NewRecorder()
		g.handleReleaseDraft(w, releaseDraftTestRequest(g, form).WithContext(ctx), owner, root)
		return w.Code
	}
	if status := call(); status != http.StatusSeeOther {
		t.Fatalf("shared owner save: %d", status)
	}
	if err := store.pg.revokeSharedSession(context.Background(), token, "admin", false); err != nil {
		t.Fatal(err)
	}
	form.Set("revision", "1")
	if status := call(); status != http.StatusForbidden {
		t.Fatalf("revoked shared session write: %d", status)
	}
	draft, err := readReleaseDraft(root, "internal")
	if err != nil || draft.Revision != 1 {
		t.Fatalf("revoked session changed draft: %+v %v", draft, err)
	}
}

func TestPublishReleaseDraftRejectsConcurrentReplacement(t *testing.T) {
	dir := t.TempDir()
	final := filepath.Join(dir, "revision.json")
	ready := make(chan struct{})
	type result struct {
		data string
		err  error
	}
	done := make(chan result, 2)
	for _, data := range []string{"first", "second"} {
		staged := filepath.Join(dir, data+".stage")
		if err := os.WriteFile(staged, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		go func() {
			<-ready
			done <- result{data, publishReleaseDraft(staged, final)}
		}()
	}
	close(ready)

	var winner string
	conflicts := 0
	for range 2 {
		result := <-done
		switch {
		case result.err == nil:
			if winner != "" {
				t.Fatal("both writers published the same draft revision")
			}
			winner = result.data
		case errors.Is(result.err, os.ErrExist):
			conflicts++
		default:
			t.Fatalf("unexpected publication error: %v", result.err)
		}
	}
	body, err := os.ReadFile(final)
	if err != nil || string(body) != winner || conflicts != 1 {
		t.Fatalf("winning revision was not retained: winner=%q body=%q conflicts=%d err=%v", winner, body, conflicts, err)
	}
}
