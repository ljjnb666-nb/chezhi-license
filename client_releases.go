package main

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

type clientReleaseView struct {
	Channel  string
	State    string
	Sequence uint64
	Expires  string
	Digest   string
	Warning  string
	Active   bool
	Release  *updatefeed.Release
	Draft    *releaseDraft
	Outcomes *releaseOutcomeReport
	History  *releaseHistory
}

func clientReleaseRoot() string {
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		return filepath.Join(home, ".chezhi-client-updates")
	}
	return ""
}

func (w Web) serveClientReleases(rw http.ResponseWriter, r *http.Request, who Principal, authenticated bool) {
	if !authenticated || who.Role != "owner" {
		http.Error(rw, "权限不足", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "view=client-releases" {
		http.NotFound(rw, r)
		return
	}
	var entries []clientReleaseView
	if root := clientReleaseRoot(); root != "" {
		entries = clientReleaseEntries(root, time.Now())
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	_ = page.Execute(rw, View{Section: "client-releases", Principal: who, ClientReleases: entries, CSRF: w.csrf})
}

func clientReleaseEntries(root string, now time.Time) []clientReleaseView {
	var result []clientReleaseView
	keys, _ := updatefeed.ParsePublicKeys(readReleaseFile(root, "catalog-public-key.hex", 1024))
	for _, channel := range []string{"stable", "internal"} {
		raw, sig := managedReleaseFiles(root, channel)
		row := managedReleaseView(channel, keys, raw, sig, now)
		row.Outcomes = readReleaseOutcomes(root, channel, now)
		row.History = readClientReleaseHistory(root, channel, now)
		if draft, err := readReleaseDraft(root, channel); err == nil {
			row.Draft = &draft
		}
		result = append(result, row)
	}
	return result
}

func managedReleaseFiles(root, channel string) ([]byte, []byte) {
	name := channel + ".envelope.json"
	if _, err := os.Lstat(filepath.Join(root, name)); os.IsNotExist(err) {
		return readReleaseFile(root, channel+".json", updatefeed.MaxFeed),
			readReleaseFile(root, channel+".sig", ed25519.SignatureSize)
	}
	var envelope struct {
		Catalog   []byte `json:"catalog"`
		Signature []byte `json:"signature"`
	}
	if err := json.Unmarshal(readReleaseFile(root, name, 48<<10), &envelope); err != nil {
		return nil, nil
	}
	return envelope.Catalog, envelope.Signature
}

func managedReleaseView(channel string, keys []ed25519.PublicKey, raw, sig []byte, now time.Time) clientReleaseView {
	row := clientReleaseView{Channel: channel, State: "无有效签名清单"}
	catalog, checkpoint, err := updatefeed.Accept(raw, sig, keys, channel, updatefeed.Checkpoint{}, now)
	if err != nil {
		// Expired input may only be attributed to the owner after validating
		// the entire signed catalog at a time when it was in effect.
		var observed updatefeed.Catalog
		if len(raw) > updatefeed.MaxFeed || json.Unmarshal(raw, &observed) != nil || now.Before(observed.Expires) {
			return row
		}
		catalog, checkpoint, err = updatefeed.Accept(raw, sig, keys, channel, updatefeed.Checkpoint{}, observed.Issued)
		if err != nil {
			return row
		}
		row.State = "签名清单已过期"
		row.Warning = "请离线续签并重新审批发布"
	} else if catalog.Release == nil {
		row.State = "签名清单已暂停提供更新"
	} else {
		row.State = "有有效签名清单"
	}
	if now.Before(catalog.Expires) && catalog.Expires.Sub(now) <= 24*time.Hour {
		row.Warning = "签名清单将在 24 小时内到期"
	}
	row.Sequence = catalog.Sequence
	row.Active = now.Before(catalog.Expires)
	row.Expires = catalog.Expires.UTC().Format(time.RFC3339)
	row.Digest = checkpoint.CatalogSHA256
	row.Release = catalog.Release
	return row
}

func readReleaseFile(root, name string, limit int64) []byte {
	parent, err := os.Lstat(root)
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 {
		return nil
	}
	path := filepath.Join(root, name)
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 || stat.Size() > limit {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(stat, opened) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}
