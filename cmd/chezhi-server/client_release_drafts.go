package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"chezhi.local/licenseprototype/updatefeed"
)

type releaseDraft struct {
	Revision       uint64
	Version        string
	Commit         string
	Notes          string
	Policy         string
	RolloutPercent uint8
	MinimumVersion string
	Actor          string
	SavedAt        time.Time
	ManifestDigest string
	Withdrawal     bool
	Approval       string
}

var errDraftConflict = errors.New("release draft changed")
var errDraftManifest = errors.New("signed manifest changed or does not match the draft")
var errReviewConfig = errors.New("dedicated release review key or distribution destination unavailable")
var releaseCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

func validReleaseDraft(d releaseDraft) bool {
	return updatefeed.ValidateReleasePolicy(d.Version, d.Policy, d.RolloutPercent, d.MinimumVersion) == nil &&
		releaseCommit.MatchString(d.Commit) && utf8.ValidString(d.Notes) &&
		len(d.Notes) <= 8192 && !strings.ContainsRune(d.Notes, 0)
}

func draftName(channel string, revision uint64) string {
	return fmt.Sprintf("%s-draft-%020d.json", channel, revision)
}

func listReleaseDrafts(root, channel string) ([]uint64, error) {
	dir, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private release directory required")
	}
	files, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	prefix := channel + "-draft-"
	var revisions []uint64
	// ReadDir sorts names. The fixed-width suffix preserves revision order.
	for _, file := range files {
		name := file.Name()
		if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+20+len(".json") {
			continue
		}
		n, err := strconv.ParseUint(name[len(prefix):len(prefix)+20], 10, 64)
		if err == nil && n > 0 && name == draftName(channel, n) {
			revisions = append(revisions, n)
		}
	}
	return revisions, nil
}

func readDraftRevision(root, channel string, revision uint64) (releaseDraft, error) {
	var draft releaseDraft
	raw := readReleaseFile(root, draftName(channel, revision), 64<<10)
	if json.Unmarshal(raw, &draft) != nil || draft.Revision != revision || !validReleaseDraft(draft) {
		return releaseDraft{}, errors.New("release draft history unavailable")
	}
	return draft, nil
}

func readReleaseDraft(root, channel string) (releaseDraft, error) {
	revisions, err := listReleaseDrafts(root, channel)
	if err != nil || len(revisions) == 0 {
		return releaseDraft{}, err
	}
	return readDraftRevision(root, channel, revisions[len(revisions)-1])
}

// Commit the edit and its audit metadata in one immutable file.
// Publishing without replacement arbitrates concurrent editors across processes.
func appendReleaseDraft(root, channel string, draft releaseDraft) error {
	f, err := os.CreateTemp(root, ".release-draft-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := errors.Join(json.NewEncoder(f).Encode(draft), f.Sync(), f.Close()); err != nil {
		return err
	}
	err = publishReleaseDraft(f.Name(), filepath.Join(root, draftName(channel, draft.Revision)))
	if errors.Is(err, os.ErrExist) {
		return errDraftConflict
	}
	if err != nil {
		return err
	}
	dir, err := os.Open(root)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func reviewReleaseDraftFrom(root, channel string, draft *releaseDraft, expected string, withdrawal bool, now time.Time, managed bool) error {
	raw, sig := managedReleaseFiles(root, channel)
	trust := loadReleaseCatalogTrust(root)
	catalog, checkpoint, err := trust.accept(raw, sig, channel, now)
	if err != nil || withdrawal != (catalog.Release == nil) || checkpoint.CatalogSHA256 != expected || draft.Revision == 0 {
		return errDraftManifest
	}
	if r := catalog.Release; r != nil && (r.Version != draft.Version || r.Commit != draft.Commit || r.Notes != draft.Notes ||
		r.Policy != draft.Policy || r.RolloutPercent != draft.RolloutPercent || r.MinimumVersion != draft.MinimumVersion) {
		return errDraftManifest
	}
	reviewKey := loadReviewKey(root, trust, managed)
	if reviewKey == nil {
		return errReviewConfig
	}
	defer clear(reviewKey)
	expires := now.Add(24 * time.Hour)
	if catalog.Expires.Before(expires) {
		expires = catalog.Expires
	}
	approval, err := updatefeed.SignApproval(updatefeed.Approval{
		Audience: strings.TrimSpace(string(readReleaseFile(root, "publication-audience.txt", 128))),
		Channel:  channel, Digest: checkpoint.CatalogSHA256, Sequence: checkpoint.Sequence,
		Revision: draft.Revision + 1, Withdraw: withdrawal, Issued: now, Expires: expires,
	}, reviewKey, now)
	if err != nil {
		return errReviewConfig
	}
	draft.ManifestDigest, draft.Withdrawal, draft.Approval = checkpoint.CatalogSHA256, withdrawal, string(approval)
	return nil
}

func loadReviewKey(root string, trust releaseCatalogTrust, managed bool) ed25519.PrivateKey {
	keyFile := readReleaseFile(root, "approval-key.pem", 1024)
	defer clear(keyFile)
	block, tail := pem.Decode(keyFile)
	if block == nil || block.Type != "PRIVATE KEY" || len(tail) != 0 {
		return nil
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	reviewKey, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil
	}
	reviewPublicKey := reviewKey.Public().(ed25519.PublicKey)
	for _, keyring := range [][]ed25519.PublicKey{trust.keys, trust.packages} {
		for _, key := range keyring {
			if subtle.ConstantTimeCompare(reviewPublicKey, key) == 1 {
				clear(reviewKey)
				return nil
			}
		}
	}
	if managed && !reviewPublicKey.Equal(releaseAuditPublicKey(root)) {
		clear(reviewKey)
		return nil
	}
	return reviewKey
}

func reviewInputsReady(root string, trust releaseCatalogTrust) bool {
	key := loadReviewKey(root, trust, true)
	defer clear(key)
	return key != nil && strings.TrimSpace(string(readReleaseFile(root, "publication-audience.txt", 128))) != ""
}

func (g *adminGateway) handleReleaseDraft(rw http.ResponseWriter, r *http.Request, session adminSession, root string) {
	g.handleReleaseDraftStorage(rw, r, session, legacyReleaseStorage(root))
}

func (g *adminGateway) handleReleaseDraftStorage(rw http.ResponseWriter, r *http.Request, session adminSession, storage releaseStorage) {
	root := storage.drafts
	if session.role != "owner" || session.name != "admin" || g.owner == nil {
		http.Error(rw, "权限不足", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/" || r.URL.RawQuery != "view=client-releases" {
		http.Error(rw, "请求方式无效", http.StatusMethodNotAllowed)
		return
	}
	if !storage.writable() {
		http.Error(rw, "发布配置不可用", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(rw, r.Body, 32768)
	if parseScalarForm(r) != nil || !g.w.originOK(r) ||
		subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(session.csrf)) != 1 {
		http.Error(rw, "请求无效", http.StatusForbidden)
		return
	}
	form := r.PostForm.Get
	channel, action := form("channel"), form("action")
	revision, err := strconv.ParseUint(form("revision"), 10, 64)
	if (channel != "stable" && channel != "internal") || (action != "save" && action != "review" && action != "review-withdrawal") || err != nil {
		http.Error(rw, "草稿参数无效", http.StatusBadRequest)
		return
	}
	allowed := false
	_, shared := r.Context().Value(serverRequestKey{}).(serverRequest)
	if shared {
		allowed, err = g.w.s.pg.allowShared(r.Context(), "account", digestSecret("account:"+session.name), 12, 5)
		if err != nil {
			http.Error(rw, "无法验证管理员身份", http.StatusServiceUnavailable)
			return
		}
	} else {
		allowed = g.budget()
	}
	if !allowed {
		rw.Header().Set("Retry-After", "60")
		http.Error(rw, "尝试次数过多", http.StatusTooManyRequests)
		return
	}
	if !g.verifyOwner(form("current_password")) {
		g.securityAuditContext(r.Context(), session.name, "release_review_denied")
		http.Error(rw, "管理员密码不正确", http.StatusForbidden)
		return
	}
	draft, err := readReleaseDraft(root, channel)
	if err != nil {
		http.Error(rw, "草稿目录不可用", http.StatusServiceUnavailable)
		return
	}
	if draft.Revision != revision || revision == ^uint64(0) {
		http.Error(rw, "草稿已变更，请刷新后重试", http.StatusConflict)
		return
	}
	now := g.now().UTC()
	if action == "save" {
		draft = releaseDraft{Version: form("version"), Commit: form("commit"), Policy: form("policy"),
			Notes: strings.ReplaceAll(form("notes"), "\r\n", "\n"), MinimumVersion: form("minimum_version")}
		if value := form("rollout_percent"); value != "" {
			percent, parseErr := strconv.ParseUint(value, 10, 8)
			if parseErr != nil || percent == 0 || percent > 100 {
				http.Error(rw, "灰度比例必须为 1 至 100", http.StatusBadRequest)
				return
			}
			draft.RolloutPercent = uint8(percent)
		}
		if !validReleaseDraft(draft) {
			http.Error(rw, "版本、提交、策略或更新日志无效", http.StatusBadRequest)
			return
		}
	} else {
		if err := reviewReleaseDraftFrom(storage.input, channel, &draft, form("manifest_digest"), action == "review-withdrawal", now, storage.managed); errors.Is(err, errReviewConfig) {
			http.Error(rw, "审核签名配置不可用", http.StatusServiceUnavailable)
			return
		} else if err != nil {
			http.Error(rw, "签名清单与草稿不一致、已变更或已过期", http.StatusConflict)
			return
		}
	}
	draft.Revision, draft.Actor, draft.SavedAt = revision+1, session.name, now
	if shared {
		err = g.w.s.pg.transaction(r.Context(), nil, func(ctx context.Context, tx *sql.Tx) error {
			if _, err := lockAccountRevision(ctx, tx, false); err != nil {
				return err
			}
			return appendReleaseDraft(root, channel, draft)
		})
	} else {
		err = appendReleaseDraft(root, channel, draft)
	}
	switch {
	case errors.Is(err, errDraftConflict):
		http.Error(rw, "草稿已变更，请刷新后重试", http.StatusConflict)
	case errors.Is(err, errSessionInvalid), errors.Is(err, errAccountChanged):
		http.Error(rw, "会话已失效，请重新登录", http.StatusForbidden)
	case err != nil:
		http.Error(rw, "无法确认草稿写入，请刷新核对", http.StatusServiceUnavailable)
	default:
		http.Redirect(rw, r, "/?view=client-releases", http.StatusSeeOther)
	}
}
