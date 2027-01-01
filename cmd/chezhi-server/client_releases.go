package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

const selfSignedReleaseDir = ".chezhi-client-updates-self-signed"

type clientReleaseView struct {
	Channel                     string
	State                       string
	Status                      string
	Sequence                    uint64
	IssuedAt                    time.Time
	Expires                     string
	Digest                      string
	Warning                     string
	Active                      bool
	Release                     *updatefeed.Release
	Draft                       *releaseDraft
	DraftEnabled, ReviewEnabled bool
	Outcomes                    *releaseOutcomeReport
	History                     *releaseHistory
}

func clientReleaseRoot() string {
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		switch os.Getenv("CHEZHI_WINDOWS_UPDATE_SCOPE") {
		case "":
			return filepath.Join(home, ".chezhi-client-updates")
		case updatefeed.SelfSignedSchema:
			return filepath.Join(home, selfSignedReleaseDir)
		}
	}
	return ""
}

type releaseCatalogTrust struct {
	schema         string
	keys, packages []ed25519.PublicKey
}

func loadReleaseCatalogTrust(root string) releaseCatalogTrust {
	keys, _ := updatefeed.ParsePublicKeys(readReleaseFile(root, "catalog-public-key.hex", 1024))
	trust := releaseCatalogTrust{schema: updatefeed.Schema, keys: keys}
	if filepath.Base(root) == selfSignedReleaseDir || root == cloudReleaseInputs {
		trust.schema = updatefeed.SelfSignedSchema
		trust.packages, _ = updatefeed.ParsePublicKeys(readReleaseFile(root, "setup-public-key.hex", 1024))
		for _, key := range trust.packages {
			if slices.ContainsFunc(keys, func(catalog ed25519.PublicKey) bool { return bytes.Equal(catalog, key) }) {
				trust.packages = nil
				break
			}
		}
	}
	return trust
}

func (trust releaseCatalogTrust) accept(raw, sig []byte, channel string, now time.Time) (updatefeed.Catalog, updatefeed.Checkpoint, error) {
	if trust.schema == updatefeed.SelfSignedSchema && len(trust.packages) == 0 {
		return updatefeed.Catalog{}, updatefeed.Checkpoint{}, errors.New("independent Setup keys are missing")
	}
	catalog, checkpoint, err := updatefeed.AcceptForSchema(raw, sig, trust.keys, trust.schema, channel, updatefeed.Checkpoint{}, now)
	if err == nil && trust.schema == updatefeed.SelfSignedSchema && catalog.Release != nil {
		err = updatefeed.VerifyPackageClaim(channel, *catalog.Release, trust.packages)
	}
	return catalog, checkpoint, err
}

func (w Web) serveClientReleases(rw http.ResponseWriter, r *http.Request, who Principal, authenticated bool) {
	if !authenticated || who.Role != "owner" {
		http.Error(rw, "权限不足", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		browserError(rw, r, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	channel, number, ok := releaseHistoryQuery(r.URL.RawQuery)
	if !ok || r.URL.ForceQuery || r.URL.RawPath != "" {
		http.NotFound(rw, r)
		return
	}
	storage := configuredReleaseStorage()
	entries := releaseStorageEntries(storage, time.Now(), channel, number)
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", adminWorkspaceCSP)
	_ = page.Execute(rw, View{
		Production:          productionUI(r),
		LeaseHistoryEnabled: w.leaseHistoryEnabled(r),
		OfflineIssuance:     w.offlineIssuanceNav(r, who.Role),
		Section:             "client-releases",
		Principal:           who,
		ClientReleases:      entries,
		ClientVersionGroups: clientVersionGroups(entries),
		CSRF:                w.csrf,
	})
}

func releaseHistoryQuery(raw string) (string, int, bool) {
	if raw == "view=client-releases" {
		return "", 1, true
	}
	parts := strings.Split(raw, "&")
	if len(parts) != 3 || parts[0] != "view=client-releases" || !strings.HasPrefix(parts[1], "history=") || !strings.HasPrefix(parts[2], "page=") {
		return "", 0, false
	}
	channel := strings.TrimPrefix(parts[1], "history=")
	value := strings.TrimPrefix(parts[2], "page=")
	n, err := strconv.Atoi(value)
	if (channel != "stable" && channel != "internal") || err != nil || n < 1 || n > 10000 || strconv.Itoa(n) != value {
		return "", 0, false
	}
	return channel, n, true
}

func clientReleaseEntries(root string, now time.Time) []clientReleaseView {
	return clientReleaseEntriesPage(root, now, "", 1)
}

func clientReleaseEntriesPage(root string, now time.Time, selected string, number int) []clientReleaseView {
	return releaseStorageEntries(legacyReleaseStorage(root), now, selected, number)
}

func releaseStorageEntries(storage releaseStorage, now time.Time, selected string, number int) []clientReleaseView {
	if storage.input == "" && !storage.managed {
		return nil
	}
	var result []clientReleaseView
	root := storage.input
	trust := loadReleaseCatalogTrust(root)
	writable := storage.writable()
	for _, channel := range []string{"stable", "internal"} {
		raw, sig := managedReleaseFiles(root, channel)
		row := managedReleaseWithTrust(channel, trust, raw, sig, now)
		if storage.managed && row.Status == "no_verified_catalog" {
			switch {
			case !privateReleaseDirectory(root):
				row.Status, row.State = "source_unavailable", "版本来源不可用"
			case releaseCatalogAbsent(root, channel):
				row.Status, row.State = "source_empty", "该渠道尚无签名清单"
			}
		}
		row.Outcomes = readReleaseOutcomes(root, channel, now)
		historyPage := 1
		if selected == channel {
			historyPage = number
		}
		if storage.drafts != "" {
			row.History = readReleaseHistoryFrom(storage.drafts, root, channel, now, historyPage)
			if draft, err := readReleaseDraft(storage.drafts, channel); err == nil && writable {
				row.Draft = &draft
				row.DraftEnabled = true
				row.ReviewEnabled = row.Active && draft.Revision > 0 && (!storage.managed || reviewInputsReady(root, trust))
			}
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
	return managedReleaseWithTrust(channel, releaseCatalogTrust{schema: updatefeed.Schema, keys: keys}, raw, sig, now)
}

func managedReleaseWithTrust(channel string, trust releaseCatalogTrust, raw, sig []byte, now time.Time) clientReleaseView {
	row := clientReleaseView{Channel: channel, State: "无有效签名清单", Status: "no_verified_catalog"}
	catalog, checkpoint, err := trust.accept(raw, sig, channel, now)
	if err != nil {
		// Expired input may only be attributed to the owner after validating
		// the entire signed catalog at a time when it was in effect.
		var observed updatefeed.Catalog
		if len(raw) > updatefeed.MaxFeed || json.Unmarshal(raw, &observed) != nil || now.Before(observed.Expires) {
			return row
		}
		catalog, checkpoint, err = trust.accept(raw, sig, channel, observed.Issued)
		if err != nil {
			return row
		}
		row.State = "签名清单已过期"
		row.Status = "expired"
		row.Warning = "请离线续签并重新审批发布"
	} else if catalog.Release == nil {
		row.State = "签名清单已暂停提供更新"
		row.Status = "withdrawn"
	} else {
		row.State = "有有效签名清单"
		row.Status = "valid"
	}
	if now.Before(catalog.Expires) && catalog.Expires.Sub(now) <= 24*time.Hour {
		row.Warning = "签名清单将在 24 小时内到期"
	}
	row.Sequence = catalog.Sequence
	row.IssuedAt = catalog.Issued.UTC()
	row.Active = now.Before(catalog.Expires)
	row.Expires = catalog.Expires.UTC().Format(time.RFC3339)
	row.Digest = checkpoint.CatalogSHA256
	row.Release = catalog.Release
	return row
}

func readReleaseFile(root, name string, limit int64) []byte {
	if !privateReleaseDirectory(root) {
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
