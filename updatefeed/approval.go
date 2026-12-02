package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const ApprovalLimit = 4096
const approvalSchema = "chezhi.windows-update-approval.v1"

var audiencePattern = regexp.MustCompile(`^[a-f0-9]{32}/[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

type Approval struct {
	Schema   string    `json:"schema"`
	Audience string    `json:"audience"`
	Channel  string    `json:"channel"`
	Digest   string    `json:"catalog_sha256"`
	Sequence uint64    `json:"catalog_sequence"`
	Revision uint64    `json:"review_revision"`
	Withdraw bool      `json:"withdrawal"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
}

type signedApproval struct {
	Approval  []byte `json:"approval"`
	Signature []byte `json:"signature"`
}

func (a Approval) valid(now time.Time) bool {
	return a.Schema == approvalSchema && audiencePattern.MatchString(a.Audience) &&
		(a.Channel == "internal" || a.Channel == "stable") && shaRE.MatchString(a.Digest) &&
		a.Sequence > 0 && a.Revision > 0 && !a.Issued.IsZero() && !now.Before(a.Issued) &&
		now.Before(a.Expires) && a.Expires.Sub(a.Issued) <= 24*time.Hour
}

// SignApproval uses a dedicated review key. It produces an auditable decision
// for the publisher and has no authority to sign a client update catalog.
func SignApproval(value Approval, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	value.Schema = approvalSchema
	if len(key) != ed25519.PrivateKeySize || !value.valid(now) {
		return nil, errors.New("invalid release review")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedApproval{body, ed25519.Sign(key, body)})
}

func verifyApproval(data []byte, key ed25519.PublicKey, now time.Time) (Approval, error) {
	var a Approval
	var signed signedApproval
	if len(data) > ApprovalLimit || len(key) != ed25519.PublicKeySize ||
		json.Unmarshal(data, &signed) != nil || !ed25519.Verify(key, signed.Approval, signed.Signature) {
		return a, errors.New("invalid review signature")
	}
	if err := json.Unmarshal(signed.Approval, &a); err != nil || !a.valid(now) {
		return Approval{}, errors.New("invalid or expired review")
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(signed.Approval, canonical) {
		return Approval{}, errors.New("invalid review representation")
	}
	return a, nil
}

// VerifyHistoricalApproval verifies a stored approval at its signed issue time.
// It is for the audit view only; an expired result cannot authorize publication.
func VerifyHistoricalApproval(data []byte, key ed25519.PublicKey, now time.Time) (Approval, error) {
	var envelope signedApproval
	var decoded Approval
	if len(data) > ApprovalLimit || json.Unmarshal(data, &envelope) != nil ||
		json.Unmarshal(envelope.Approval, &decoded) != nil || decoded.Issued.After(now) {
		return Approval{}, errors.New("invalid historical approval")
	}
	return verifyApproval(data, key, decoded.Issued)
}
