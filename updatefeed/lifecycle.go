package updatefeed

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ParsePublicKeys reads the independently pinned public catalog keys.
func ParsePublicKeys(data []byte) ([]ed25519.PublicKey, error) {
	fields := strings.Fields(string(data))
	if len(data) > 1024 || len(fields) == 0 || len(fields) > 2 ||
		(len(fields) == 2 && strings.EqualFold(fields[0], fields[1])) {
		return nil, errors.New("one or two distinct Ed25519 public keys required")
	}
	keys := make([]ed25519.PublicKey, 0, len(fields))
	for _, value := range fields {
		key, err := hex.DecodeString(value)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		keys = append(keys, key)
	}
	return keys, nil
}

const (
	CatalogCurrent  = "current"
	CatalogExpiring = "expiring"
	CatalogExpired  = "expired"
)

type CatalogWatch struct {
	Status        string    `json:"status"`
	Channel       string    `json:"channel"`
	Sequence      uint64    `json:"sequence"`
	CatalogSHA256 string    `json:"catalog_sha256"`
	Expires       time.Time `json:"expires"`
	Withdrawn     bool      `json:"withdrawn"`
}

// WatchCatalog can classify an expired but authentic envelope. It does not
// authorize installation or publication.
func WatchCatalog(body []byte, keys []ed25519.PublicKey, channel string, floor uint64, expectedDigest string, now time.Time, warning time.Duration) (CatalogWatch, error) {
	return WatchCatalogForSchema(body, keys, Schema, channel, floor, expectedDigest, now, warning)
}

func WatchCatalogForSchema(body []byte, keys []ed25519.PublicKey, schema, channel string, floor uint64, expectedDigest string, now time.Time, warning time.Duration) (CatalogWatch, error) {
	if floor == 0 || warning <= 0 || warning > 7*24*time.Hour || (expectedDigest != "" && !shaRE.MatchString(expectedDigest)) {
		return CatalogWatch{}, errors.New("invalid catalog watch policy")
	}
	catalog, checkpoint, err := authenticateEnvelopeForSchema(body, keys, schema, channel, now, true)
	if err != nil {
		return CatalogWatch{}, err
	}
	if checkpoint.Sequence < floor || (expectedDigest != "" && checkpoint.CatalogSHA256 != expectedDigest) {
		return CatalogWatch{}, errors.New("catalog differs from the monitored publication")
	}
	status := CatalogCurrent
	if !now.Before(catalog.Expires) {
		status = CatalogExpired
	} else if catalog.Expires.Sub(now) <= warning {
		status = CatalogExpiring
	}
	return CatalogWatch{status, channel, checkpoint.Sequence, checkpoint.CatalogSHA256, catalog.Expires, catalog.Release == nil}, nil
}

// ProbeRelease requires the exact, current publication before a full network probe.
func ProbeRelease(body []byte, keys []ed25519.PublicKey, channel string, floor uint64, digest string, now time.Time) (Release, error) {
	return ProbeReleaseForSchema(body, keys, Schema, channel, floor, digest, now)
}

func ProbeReleaseForSchema(body []byte, keys []ed25519.PublicKey, schema, channel string, floor uint64, digest string, now time.Time) (Release, error) {
	if floor == 0 || !shaRE.MatchString(digest) {
		return Release{}, errors.New("a sequence floor and pinned publication digest are required")
	}
	catalog, checkpoint, err := authenticateEnvelopeForSchema(body, keys, schema, channel, now, false)
	if err != nil {
		return Release{}, err
	}
	if checkpoint.Sequence < floor || checkpoint.CatalogSHA256 != digest || catalog.Release == nil {
		return Release{}, errors.New("publication changed or was withdrawn")
	}
	return *catalog.Release, nil
}

// PlanRenewal derives the next catalog from an explicitly identified signed
// publication, preserving release and withdrawal policy exactly.
func PlanRenewal(body []byte, keys []ed25519.PublicKey, channel, previousDigest string, now time.Time, lifetime time.Duration) (Catalog, error) {
	return PlanRenewalForSchema(body, keys, Schema, channel, previousDigest, now, lifetime)
}

func PlanRenewalForSchema(body []byte, keys []ed25519.PublicKey, schema, channel, previousDigest string, now time.Time, lifetime time.Duration) (Catalog, error) {
	publicAnnual := channel == PublicStable && schema == SelfSignedSchema
	if !shaRE.MatchString(previousDigest) || (publicAnnual && lifetime != 0) ||
		(!publicAnnual && (lifetime <= 0 || lifetime > 7*24*time.Hour)) {
		return Catalog{}, errors.New("expected prior catalog digest and channel-appropriate renewal lifetime")
	}
	previous, checkpoint, err := authenticateEnvelopeForSchema(body, keys, schema, channel, now, true)
	if err != nil {
		return Catalog{}, err
	}
	if checkpoint.CatalogSHA256 != previousDigest || previous.Sequence == ^uint64(0) {
		return Catalog{}, errors.New("prior catalog digest or sequence invalid")
	}
	expires := now.Add(lifetime)
	if publicAnnual {
		expires = PublicExpiry(now)
	}
	if !expires.After(previous.Expires) {
		return Catalog{}, errors.New("renewal must extend the validity window")
	}
	previous.Sequence++
	previous.Issued, previous.Expires = now.UTC(), expires.UTC()
	if schema == SelfSignedSchema && previous.Release != nil {
		previous.Release.PackageSignature = ""
	}
	return previous, nil
}
