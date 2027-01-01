package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

func TestClientReleaseViewOwnerAndMethod(t *testing.T) {
	for _, tc := range []struct {
		role, method, query string
		login               bool
		want                int
	}{
		{"owner", "GET", "view=client-releases", false, 403},
		{"viewer", "GET", "view=client-releases", true, 403},
		{"owner", "POST", "view=client-releases", true, 405},
		{"owner", "GET", "view=client-releases&q=ignored", true, 404},
		{"owner", "GET", "view=client-releases", true, 200},
	} {
		response := httptest.NewRecorder()
		Web{}.serveClientReleases(response, httptest.NewRequest(tc.method, "/?"+tc.query, nil), Principal{Role: tc.role}, tc.login)
		if response.Code != tc.want {
			t.Fatalf("%+v status %d", tc, response.Code)
		}
		if tc.want == 200 && response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable release page")
		}
	}
}

func TestClientReleaseViewDistinguishesExpiryAndUntrustedData(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	catalog := updatefeed.Catalog{Schema: updatefeed.Schema, Channel: "internal", Sequence: 42, Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour)}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, raw)
	current := managedReleaseView("internal", []ed25519.PublicKey{pub}, raw, sig, now)
	if current.Sequence != 42 || len(current.Digest) != 64 || !strings.Contains(current.Warning, "24 小时") {
		t.Fatalf("will expire: %+v", current)
	}
	expired := managedReleaseView("internal", []ed25519.PublicKey{pub}, raw, sig, catalog.Expires)
	if expired.State != "签名清单已过期" || expired.Digest != current.Digest {
		t.Fatalf("expired: %+v", expired)
	}
	sig[0] ^= 1
	untrusted := managedReleaseView("internal", []ed25519.PublicKey{pub}, raw, sig, catalog.Expires)
	if untrusted.Sequence != 0 || untrusted.Digest != "" || untrusted.Warning != "" {
		t.Fatalf("untrusted expiry was displayed: %+v", untrusted)
	}
}

func TestClientReleaseEnvelopeTakesPrecedenceOverDetachedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Termux catalog directory mode checks require POSIX permissions")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("internal.json", []byte("legacy"))
	write("internal.sig", []byte("detached"))
	raw, sig := managedReleaseFiles(root, "internal")
	if string(raw) != "legacy" || string(sig) != "detached" {
		t.Fatal("legacy signature pair was not available")
	}
	envelope, err := json.Marshal(map[string][]byte{"catalog": []byte("current"), "signature": []byte("atomic")})
	if err != nil {
		t.Fatal(err)
	}
	write("internal.envelope.json", envelope)
	raw, sig = managedReleaseFiles(root, "internal")
	if !bytes.Equal(raw, []byte("current")) || !bytes.Equal(sig, []byte("atomic")) {
		t.Fatal("did not display the atomic envelope")
	}
	write("internal.envelope.json", []byte("invalid"))
	if raw, sig := managedReleaseFiles(root, "internal"); raw != nil || sig != nil {
		t.Fatal("malformed envelope fell back to detached files")
	}
}

func TestClientReleaseOutcomesRenderImportedCounts(t *testing.T) {
	var rendered strings.Builder
	report := &releaseOutcomeReport{Day: "2026-12-01", Rows: []releaseOutcomeRow{
		{Action: "应用更新", Result: "已回滚旧版", Count: 2},
	}}
	view := View{Section: "client-releases", Principal: Principal{Role: "owner"},
		ClientReleases: []clientReleaseView{{Channel: "internal", Outcomes: report}, {Channel: "stable"}}}
	if err := page.Execute(&rendered, view); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	dayLabel := "2026-12-01 UTC · 已导入样本"
	if cloudBrowserRequest(httptest.NewRequest("GET", "/", nil)) {
		dayLabel = "2026-12-01（协调世界时） · 已导入样本"
	}
	for _, text := range []string{dayLabel, "<td>已回滚旧版</td><td>2</td>", "暂无可信的已导入统计"} {
		if !strings.Contains(body, text) {
			t.Fatalf("missing outcome presentation: %q", text)
		}
	}
}

func TestClientReleasePageChineseAndUnconfiguredGuidance(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []clientReleaseView
		want []string
	}{
		{"unconfigured", []clientReleaseView{{Channel: "stable", State: "无有效签名清单"}, {Channel: "internal", State: "无有效签名清单"}}, []string{"正式发布", "内部测试", "版本与签名状态", "版本草稿暂不可用", "保存版本草稿", "没有分发回执不能视为已发布"}},
		{"readonly", []clientReleaseView{{Channel: "stable", State: "有有效签名清单", Active: true, clientVersionCatalogView: clientVersionCatalogView{Digest: strings.Repeat("a", 64), Sequence: 8}}}, []string{"有有效签名清单", "版本草稿暂不可用"}},
		{"empty-configured", []clientReleaseView{{Channel: "stable", State: "无有效签名清单", Draft: &releaseDraft{}, DraftEnabled: true}}, []string{"尚未创建版本草稿", "保存草稿", "保存不会发布更新"}},
		{"missing-root", nil, []string{"版本管理尚未配置"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rendered strings.Builder
			if err := page.Execute(&rendered, View{Section: "client-releases", Principal: Principal{Role: "owner"}, ClientReleases: tc.rows}); err != nil {
				t.Fatal(err)
			}
			body := rendered.String()
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Fatalf("missing Chinese guidance: %q", want)
				}
			}
			for _, forbidden := range []string{">stable</h2>", ">internal</h2>"} {
				if strings.Contains(body, forbidden) {
					t.Fatalf("raw channel label: %q", forbidden)
				}
			}
			if tc.name == "unconfigured" || tc.name == "readonly" {
				for _, action := range []string{`value="save"`, `value="review"`, `value="review-withdrawal"`} {
					if strings.Contains(body, action) {
						t.Fatalf("non-writable directory exposed action: %s", action)
					}
				}
			}
			if tc.name == "empty-configured" && !strings.Contains(body, "name=\"channel\" value=\"stable\"") {
				t.Fatal("wire channel changed")
			}
		})
	}
}

func TestClientReleaseWorkspaceSeparatesDraftAndDistribution(t *testing.T) {
	var rendered strings.Builder
	view := View{Section: "client-releases", Principal: Principal{Role: "owner", Name: "admin"},
		ClientReleases: []clientReleaseView{
			{Channel: "stable", State: "无有效签名清单"},
			{Channel: "internal", State: "无有效签名清单", Draft: &releaseDraft{Revision: 1, Version: "1.1.2"}, DraftEnabled: true},
		}}
	if err := page.Execute(&rendered, view); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	for _, want := range []string{"href=\"#release-stable\"", "href=\"#release-internal\"", "1.1.2", "需独立核验", "登记草稿不要求先开通更新域名"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing workspace state: %q", want)
		}
	}
	if !strings.Contains(body, `name="username" value="admin" autocomplete="username" hidden`) ||
		!strings.Contains(body, `name="minimum_version" value="" maxlength="17" autocomplete="off"`) {
		t.Fatal("release draft reauthentication can confuse the password manager's username field")
	}
	if strings.Contains(body, "value=\"review\"") || strings.Contains(body, "value=\"review-withdrawal\"") {
		t.Fatal("unverified manifest exposed review action")
	}
	if strings.Index(body, "<h3>版本草稿</h3>") > strings.Index(body, "<h3>更新结果</h3>") {
		t.Fatal("draft entry is buried below empty outcomes")
	}
}
