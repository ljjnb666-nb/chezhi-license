package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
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
	Rows     []releaseHistoryRow
	Retained int
	Skipped  int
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
	revisions, err := listReleaseDrafts(root, channel)
	if err != nil || len(revisions) == 0 {
		return nil
	}
	history := &releaseHistory{Retained: len(revisions)}
	key := releaseAuditPublicKey(root)
	audience := strings.TrimSpace(string(readReleaseFile(root, "publication-audience.txt", 128)))
	for i := len(revisions) - 1; i >= max(0, len(revisions)-releaseHistoryLimit); i-- {
		draft, err := readDraftRevision(root, channel, revisions[i])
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
