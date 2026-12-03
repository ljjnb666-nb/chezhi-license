// Package updatefeed authenticates the detached Windows update catalog.
package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Schema = "chezhi.windows-update.v1"
const SelfSignedSchema = "chezhi.windows-update.self-signed.v1"
const MaxFeed = 32 << 10
const MaxPackage = 512 << 20

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
var shaRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
var commitRE = regexp.MustCompile(`^[a-f0-9]{40}$`)

type Release struct {
	Version          string `json:"version"`
	Commit           string `json:"commit"`
	Notes            string `json:"notes"`
	Policy           string `json:"policy"`
	PackageSHA256    string `json:"package_sha256"`
	PublisherSHA256  string `json:"publisher_sha256,omitempty"`
	Bytes            int64  `json:"bytes"`
	RolloutPercent   uint8  `json:"rollout_percent,omitempty"`
	MinimumVersion   string `json:"minimum_version,omitempty"`
	PackageSignature string `json:"package_signature,omitempty"`
}

type Catalog struct {
	Schema   string    `json:"schema"`
	Channel  string    `json:"channel"`
	Sequence uint64    `json:"sequence"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
	Release  *Release  `json:"release"`
}

type Checkpoint struct {
	Sequence      uint64
	CatalogSHA256 string
}

// Accept verifies a single channel and returns the checkpoint that must be saved
// by the caller before offering an installation. A nil release disables offers.
func Accept(raw, signature []byte, keys []ed25519.PublicKey, channel string, checkpoint Checkpoint, now time.Time) (Catalog, Checkpoint, error) {
	return AcceptForSchema(raw, signature, keys, Schema, channel, checkpoint, now)
}

// AcceptForSchema holds the caller to one locally selected trust scope.
func AcceptForSchema(raw, signature []byte, keys []ed25519.PublicKey, schema, channel string, checkpoint Checkpoint, now time.Time) (Catalog, Checkpoint, error) {
	var result Catalog
	if len(raw) == 0 || len(raw) > MaxFeed || len(signature) != ed25519.SignatureSize {
		return result, checkpoint, errors.New("invalid feed size")
	}
	trusted := false
	for _, key := range keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, raw, signature) {
			trusted = true
			break
		}
	}
	if !trusted {
		return result, checkpoint, errors.New("untrusted catalog signature")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil {
		return Catalog{}, checkpoint, errors.New("invalid signed catalog")
	}
	// Canonical byte encoding excludes duplicate keys, aliases, and trailing data.
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Catalog{}, checkpoint, errors.New("catalog is not canonical")
	}
	if (schema != Schema && schema != SelfSignedSchema) || result.Schema != schema ||
		(channel != "stable" && channel != "internal") || channel != result.Channel || result.Sequence == 0 {
		return Catalog{}, checkpoint, errors.New("invalid catalog scope")
	}
	if result.Issued.IsZero() || result.Expires.IsZero() || now.Before(result.Issued) || !now.Before(result.Expires) || result.Expires.Sub(result.Issued) > 7*24*time.Hour {
		return Catalog{}, checkpoint, errors.New("catalog outside validity window")
	}
	sum := sha256.Sum256(raw)
	next := Checkpoint{result.Sequence, hex.EncodeToString(sum[:])}
	if next.Sequence < checkpoint.Sequence || (next.Sequence == checkpoint.Sequence && next.CatalogSHA256 != checkpoint.CatalogSHA256) {
		return Catalog{}, checkpoint, errors.New("catalog replay or sequence conflict")
	}
	if r := result.Release; r != nil {
		if !commitRE.MatchString(r.Commit) || len(r.Notes) > 8192 || !shaRE.MatchString(r.PackageSHA256) || r.Bytes < 1 || r.Bytes > MaxPackage ||
			ValidateReleasePolicy(r.Version, r.Policy, r.RolloutPercent, r.MinimumVersion) != nil {
			return Catalog{}, checkpoint, errors.New("invalid release metadata")
		}
		if schema == Schema && (!shaRE.MatchString(r.PublisherSHA256) || r.PackageSignature != "") ||
			schema == SelfSignedSchema && (r.PublisherSHA256 != "" || !packageSignatureRE.MatchString(r.PackageSignature)) {
			return Catalog{}, checkpoint, errors.New("release proof does not match catalog trust scope")
		}
	}
	return result, next, nil
}

func ValidateReleasePolicy(version, policy string, rollout uint8, minimum string) error {
	if !versionRE.MatchString(version) || (policy != "normal" && policy != "recommended") || rollout > 100 {
		return errors.New("invalid release policy")
	}
	if minimum != "" {
		aboveRelease, err := IsNewer(minimum, version)
		if err != nil || aboveRelease || (rollout > 0 && rollout < 100) {
			return errors.New("minimum supported version requires a full rollout and an adequate update")
		}
	}
	return nil
}

type OfferPolicy struct {
	Eligible bool
	Required bool
}

// EvaluateOffer applies a verified catalog to a local random cohort identity.
// Sequence, note changes and percentage increases do not move an installation
// to a different cohort for the same channel and version.
func EvaluateOffer(catalog Catalog, installed string, cohort [32]byte) (OfferPolicy, error) {
	r := catalog.Release
	if r == nil {
		return OfferPolicy{}, nil
	}
	newer, err := IsNewer(r.Version, installed)
	if err != nil || !newer {
		return OfferPolicy{}, err
	}
	if r.RolloutPercent > 0 && r.RolloutPercent < 100 {
		hash := sha256.New()
		hash.Write([]byte("chezhi-rollout-v1\x00" + catalog.Channel + "\x00" + r.Version + "\x00"))
		hash.Write(cohort[:])
		digest := hash.Sum(nil)
		if binary.BigEndian.Uint64(digest[:8])%100 >= uint64(r.RolloutPercent) {
			return OfferPolicy{}, nil
		}
	}
	var required bool
	if r.MinimumVersion != "" {
		required, err = IsNewer(r.MinimumVersion, installed)
		if err != nil {
			return OfferPolicy{}, err
		}
	}
	return OfferPolicy{Eligible: true, Required: required}, nil
}

func IsNewer(candidate, current string) (bool, error) {
	if !versionRE.MatchString(candidate) || !versionRE.MatchString(current) {
		return false, errors.New("invalid client version")
	}
	left, right := strings.Split(candidate, "."), strings.Split(current, ".")
	for i := range left {
		a, _ := strconv.Atoi(left[i])
		b, _ := strconv.Atoi(right[i])
		if a != b {
			return a > b, nil
		}
	}
	return false, nil
}

func (r Release) VerifyPackage(src io.Reader) error {
	if r.Bytes < 1 || r.Bytes > MaxPackage || !shaRE.MatchString(r.PackageSHA256) {
		return errors.New("invalid package metadata")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(src, r.Bytes+1))
	if err != nil {
		return fmt.Errorf("read package: %w", err)
	}
	if n != r.Bytes || hex.EncodeToString(hash.Sum(nil)) != r.PackageSHA256 {
		return errors.New("package size or digest mismatch")
	}
	return nil
}
