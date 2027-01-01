package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"chezhi.local/licenseprototype/updatefeed"
)

const releaseHistoryLimit = 20

type releaseHistoryRow struct {
	Revision, Sequence                    uint64
	Version, Commit, Actor, Event, Digest string
	SavedAt                               time.Time
	Receipt                               bool
}

type releaseHistory struct {
	Rows        []releaseHistoryRow
	Retained    int
	Skipped     int
	Page, Pages int
	Prev, Next  string
}

func releaseAuditPublicKey(root string) ed25519.PublicKey {
	block, tail := pem.Decode(readReleaseFile(root, "approval-public.pem", 1024))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(tail)) != 0 {
		return nil
	}
	value, _ := x509.ParsePKIXPublicKey(block.Bytes)
	key, _ := value.(ed25519.PublicKey)
	return key
}

func releaseReceiptName(channel string, revision uint64) string {
	return fmt.Sprintf("%s-receipt-%020d.json", channel, revision)
}

func matchesReleaseReceipt(raw []byte, approval updatefeed.Approval) bool {
	var receipt updatefeed.PublishResult
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	return receipt.Channel == approval.Channel && receipt.Digest == approval.Digest &&
		receipt.Sequence == approval.Sequence && receipt.Revision == approval.Revision &&
		receipt.Withdraw == approval.Withdraw
}

func readClientReleaseHistory(root, channel string, now time.Time) *releaseHistory {
	return readClientReleaseHistoryPage(root, channel, now, 1)
}

func releaseHistoryPath(channel string, number int) string {
	return "/?view=client-releases&history=" + channel + "&page=" + strconv.Itoa(number)
}

func releaseHistoryLink(channel string, number int) string {
	return releaseHistoryPath(channel, number) + "#release-" + channel
}

func releaseHistoryEntryURL(channel string) string {
	anchor := releaseHistoryAnchor(channel)
	if anchor == "" {
		return ""
	}
	return releaseHistoryPath(channel, 1) + "#" + anchor
}

func releaseHistoryAnchor(channel string) string {
	if channel != "stable" && channel != "internal" {
		return ""
	}
	return "release-history-" + channel
}

// Page immutable revision filenames before reading or verifying contents.
// Missing or corrupt files consume their slot and are reported, never hidden
// by silently substituting records from a different page.
func readClientReleaseHistoryPage(root, channel string, now time.Time, number int) *releaseHistory {
	return readReleaseHistoryFrom(root, root, channel, now, number)
}

func readReleaseHistoryFrom(drafts, root, channel string, now time.Time, number int) *releaseHistory {
	revisions, err := listReleaseDrafts(drafts, channel)
	if err != nil || len(revisions) == 0 {
		return nil
	}
	pages := (len(revisions)-1)/releaseHistoryLimit + 1
	if number < 1 {
		number = 1
	}
	if number > pages {
		number = pages
	}
	history := &releaseHistory{Retained: len(revisions), Page: number, Pages: pages}
	if number > 1 {
		history.Prev = releaseHistoryLink(channel, number-1)
	}
	if number < pages && number < 10000 {
		history.Next = releaseHistoryLink(channel, number+1)
	}
	end := len(revisions) - (number-1)*releaseHistoryLimit
	key := releaseAuditPublicKey(root)
	audience := strings.TrimSpace(string(readReleaseFile(root, "publication-audience.txt", 128)))
	for i := end - 1; i >= max(0, end-releaseHistoryLimit); i-- {
		draft, err := readDraftRevision(drafts, channel, revisions[i])
		if err != nil {
			history.Skipped++
			continue
		}
		row := releaseHistoryRow{Revision: draft.Revision, Version: draft.Version, Commit: draft.Commit,
			Actor: draft.Actor, SavedAt: draft.SavedAt, Event: "保存草稿"}
		if draft.Approval != "" || draft.ManifestDigest != "" {
			approval, err := updatefeed.VerifyHistoricalApproval([]byte(draft.Approval), key, now)
			if err != nil || approval.Audience != audience || approval.Channel != channel ||
				approval.Revision != draft.Revision || approval.Digest != draft.ManifestDigest || approval.Withdraw != draft.Withdrawal {
				row.Event = "审核记录待核验"
			} else {
				row.Event = "已审核发布"
				if approval.Withdraw {
					row.Event = "已审核撤回"
				}
				row.Digest, row.Sequence = approval.Digest, approval.Sequence
				row.Receipt = matchesReleaseReceipt(readReleaseFile(root, releaseReceiptName(channel, draft.Revision), 2048), approval)
			}
		}
		history.Rows = append(history.Rows, row)
	}
	return history
}
