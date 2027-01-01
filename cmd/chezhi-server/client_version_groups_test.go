package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestOwnerClientVersionGroupsTemplateContract(t *testing.T) {
	t.Setenv("CHEZHI_WINDOWS_UPDATE_SCOPE", "unconfigured-fixture")
	adminPage := page
	t.Cleanup(func() { page = adminPage })
	page = template.Must(template.New("contract").Parse(`{{range .ClientVersionGroups}}{{.ID}} {{.Label}}
{{range .Tracks}}{{.ID}} {{.Label}} {{.EmptyLabel}}{{range .Sources}} [{{.Channel}} {{.Status}} {{.State}}] {{.SourceCode}} {{.HistoryURL}}{{end}}
{{end}}{{end}}`))

	for _, tc := range []struct {
		role          string
		authenticated bool
		status        int
	}{
		{"owner", true, 200},
		{"owner", false, 403},
		{"operator", true, 403},
		{"viewer", true, 403},
	} {
		t.Run(tc.role, func(t *testing.T) {
			response := httptest.NewRecorder()
			Web{}.serveClientReleases(response, httptest.NewRequest("GET", "/?view=client-releases", nil), Principal{Role: tc.role}, tc.authenticated)
			body := response.Body.String()
			if response.Code != tc.status || strings.Contains(body, "Windows 客户端") != (tc.status == 200) {
				t.Fatalf("unexpected response %d: %s", response.Code, body)
			}
			if tc.status == 200 {
				for _, want := range []string{"official 正式版", "preview 先行版 先行版未配置", "internal 内部验收", "[stable source_unavailable", "source_unconfigured", "page=1#release-history-stable", "[public-stable source_pending 独立来源待接入]"} {
					if !strings.Contains(body, want) {
						t.Errorf("missing %q in template output %q", want, body)
					}
				}
			}
		})
	}
}

func TestClientVersionGroupsVerifiedSources(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release directory mode checks require POSIX permissions")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("catalog-public-key.hex", []byte(hex.EncodeToString(pub)))
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	read := func(at time.Time) []clientVersionTrackView {
		return clientVersionGroups(clientReleaseEntries(root, at))[0].Tracks
	}
	tracks := read(now)
	if stable := tracks[0].Sources[0]; stable.Status != "no_verified_catalog" || stable.SourceCode != "source_empty" || stable.Catalog != nil {
		t.Fatalf("empty trusted directory: %+v", stable)
	}
	if len(tracks[1].Sources) != 0 {
		t.Fatal("unconfigured preview has a source")
	}
	if err := appendReleaseDraft(root, "stable", releaseDraft{
		Revision: 1, Version: "7.0.0", Commit: strings.Repeat("a", 40), Policy: "normal", SavedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if draftOnly := read(now)[0].Sources[0]; draftOnly.Catalog != nil || draftOnly.Status != "no_verified_catalog" {
		t.Fatalf("draft promoted into version projection: %+v", draftOnly)
	}

	sign := func(channel, version string) ([]byte, []byte) {
		t.Helper()
		catalog := updatefeed.Catalog{
			Schema: updatefeed.Schema, Channel: channel, Sequence: 8,
			Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour),
		}
		if version != "" {
			catalog.Release = &updatefeed.Release{
				Version: version, Commit: strings.Repeat("a", 40), Policy: "normal",
				PackageSHA256: strings.Repeat("b", 64), PublisherSHA256: strings.Repeat("c", 64), Bytes: 64,
			}
		}
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		return raw, ed25519.Sign(key, raw)
	}
	writeEnvelope := func(filename, channel, version string) {
		t.Helper()
		raw, sig := sign(channel, version)
		envelope, err := json.Marshal(map[string][]byte{"catalog": raw, "signature": sig})
		if err != nil {
			t.Fatal(err)
		}
		write(filename, envelope)
	}
	detached, signature := sign("stable", "7.0.1")
	write("stable.json", detached)
	write("stable.sig", signature)
	writeEnvelope("stable.envelope.json", "stable", "7.0.2")
	writeEnvelope("public-stable.envelope.json", "public-stable", "7.0.3")
	writeEnvelope("internal.envelope.json", "internal", "7.0.4")
	if err := os.Remove(filepath.Join(root, "stable.envelope.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "stable.sig")); err != nil {
		t.Fatal(err)
	}
	if got := read(now)[0].Sources[0]; got.SourceCode != "source_incomplete" || got.Catalog != nil {
		t.Fatalf("incomplete detached source: %+v", got)
	}
	write("stable.sig", signature)
	writeEnvelope("stable.envelope.json", "stable", "7.0.2")
	tracks = read(now)
	stable, public, internal := tracks[0].Sources[0], tracks[0].Sources[1], tracks[2].Sources[0]
	if stable.Status != "valid" || stable.Catalog == nil || stable.Catalog.Release == nil || stable.Catalog.Release.Version != "7.0.2" {
		t.Fatalf("conflicting stable sources: %+v", stable)
	}
	if !stable.Catalog.IssuedAt.Equal(now.Add(-time.Hour)) || stable.Catalog.Expires != now.Add(time.Hour).Format(time.RFC3339) {
		t.Fatalf("expected signed catalog times: %+v", stable.Catalog)
	}
	if public.Status != "source_pending" || public.SourceCode != "source_pending" || public.HistoryURL() != "" || public.Catalog != nil || len(tracks[1].Sources) != 0 {
		t.Fatalf("public or preview inferred from local records: %+v", tracks)
	}
	if internal.Status != "valid" || internal.Catalog == nil || internal.Catalog.Release == nil || internal.Catalog.Release.Version != "7.0.4" || internal.Catalog.Sequence != stable.Catalog.Sequence || internal.Catalog.Digest == stable.Catalog.Digest {
		t.Fatalf("equal sequence across different channels: %+v", internal)
	}
	rows := clientReleaseEntries(root, now)
	if catalog := rows[0].Catalog(); catalog == nil ||
		catalog.Digest != stable.Catalog.Digest || catalog.PolicyLabel() != stable.Catalog.PolicyLabel() ||
		catalog.RolloutPercent() != 100 || catalog.RolloutPercent() != stable.Catalog.RolloutPercent() {
		t.Fatal("summary and detail disagree on verified display fields")
	}
	if rows[0].HistoryAnchor() != "release-history-stable" || rows[0].HistoryURL() != stable.HistoryURL() {
		t.Fatal("summary and detail disagree on the history target")
	}
	if err := os.Remove(filepath.Join(root, "catalog-public-key.hex")); err != nil {
		t.Fatal(err)
	}
	if got := read(now)[0].Sources[0]; got.SourceCode != "source_incomplete" || got.Catalog != nil {
		t.Fatalf("missing trust input: %+v", got)
	}
	write("catalog-public-key.hex", []byte(hex.EncodeToString(pub)))
	expired := read(now.Add(time.Hour))[0].Sources[0]
	if expired.Status != "expired" || expired.SourceCode != "expired" || expired.Catalog == nil || expired.Catalog.Digest != stable.Catalog.Digest {
		t.Fatalf("verified expired catalog: %+v", expired)
	}
	writeEnvelope("stable.envelope.json", "stable", "")
	withdrawn := read(now)[0].Sources[0]
	if withdrawn.Status != "withdrawn" || withdrawn.SourceCode != "withdrawn" || withdrawn.Catalog == nil || withdrawn.Catalog.Release != nil {
		t.Fatalf("signed withdrawal: %+v", withdrawn)
	}
	write("stable.envelope.json", []byte("invalid"))
	writeEnvelope("internal.envelope.json", "public-stable", "7.0.3")
	tracks = read(now)
	for _, rejected := range []clientVersionSourceView{tracks[0].Sources[0], tracks[2].Sources[0]} {
		if rejected.Status != "no_verified_catalog" || rejected.SourceCode != "source_unverified" || rejected.Catalog != nil {
			t.Fatalf("invalid or cross-channel envelope accepted or legacy fallback used: %+v", rejected)
		}
	}
	missing := clientVersionGroups(releaseStorageEntries(releaseStorage{managed: true, input: filepath.Join(root, "missing")}, now, "", 1))
	if got := missing[0].Tracks[0].Sources[0]; got.SourceCode != "source_unavailable" || got.Catalog != nil {
		t.Fatalf("missing configured input directory: %+v", got)
	}
}
