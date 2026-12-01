package main

import (
	"crypto/ed25519"
	"encoding/hex"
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
	Release  *updatefeed.Release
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
	if home, err := os.UserHomeDir(); err == nil {
		entries = clientReleaseEntries(filepath.Join(home, ".chezhi-client-updates"), time.Now())
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	_ = page.Execute(rw, View{Section: "client-releases", Principal: who, ClientReleases: entries})
}

func clientReleaseEntries(root string, now time.Time) []clientReleaseView {
	var result []clientReleaseView
	key, _ := hex.DecodeString(string(readReleaseFile(root, "catalog-public-key.hex", 64)))
	for _, channel := range []string{"stable", "internal"} {
		row := clientReleaseView{Channel: channel, State: "无有效签名清单"}
		raw := readReleaseFile(root, channel+".json", updatefeed.MaxFeed)
		sig := readReleaseFile(root, channel+".sig", ed25519.SignatureSize)
		catalog, _, err := updatefeed.Accept(raw, sig, []ed25519.PublicKey{key}, channel, updatefeed.Checkpoint{}, now)
		if err == nil {
			row.State = "有有效签名清单，已暂停提供更新"
			row.Sequence, row.Expires, row.Release = catalog.Sequence, catalog.Expires.UTC().Format(time.RFC3339), catalog.Release
			if row.Release != nil {
				row.State = "有有效签名清单"
			}
		}
		result = append(result, row)
	}
	return result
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
