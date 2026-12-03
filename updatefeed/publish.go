package updatefeed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

var ErrObjectMissing = errors.New("release object missing")
var ErrConcurrentPublish = errors.New("release object changed during publication")

type Object struct {
	Body     io.ReadCloser
	ETag     string
	SHA256   string // content-address metadata, if this is an installer
	Metadata map[string]string
}

// PublicationStore writes one object at a time. Put must enforce Condition
// atomically and verify the SHA256 checksum against the received bytes.
type PublicationStore interface {
	Get(ctx context.Context, key string) (Object, error)
	Put(ctx context.Context, key string, body io.ReadSeeker, options PutOptions) error
}

type PutOptions struct {
	// An empty Match creates the object only if the key is absent.
	Match       string
	ContentType string
	Cache       string
	Bytes       int64
	SHA256      string // hexadecimal SHA256 of the whole object
	Metadata    map[string]string
}

type PublishRequest struct {
	Recovery             *PublicationRecovery
	Schema               string // Empty selects the original Authenticode scope.
	PackageKeys          []ed25519.PublicKey
	Channel              string
	Audience             string
	Approval             []byte
	ReviewKey            ed25519.PublicKey
	Previous             string              // Expected SHA256 of the current catalog.
	PreviousKeys         []ed25519.PublicKey // Optional historical keys for the explicitly identified previous catalog only.
	Floor                uint64
	Initialize           bool
	Withdraw             bool
	Envelope             []byte
	Setup                io.ReadSeeker
	VerifySetupPublisher func(expectedSHA256 string) error
}

type PublishResult struct {
	Channel  string `json:"channel"`
	Sequence uint64 `json:"sequence"`
	Digest   string `json:"catalog_sha256"`
	Withdraw bool   `json:"withdrawn"`
	Revision uint64 `json:"review_revision"`
}

const maxEnvelopeSize = 48 << 10

type envelopeWire struct {
	Catalog   []byte `json:"catalog"`
	Signature []byte `json:"signature"`
}

func authenticateEnvelopeForSchema(body []byte, keys []ed25519.PublicKey, schema, channel string, now time.Time, historical bool) (Catalog, Checkpoint, error) {
	var x envelopeWire
	if len(body) < 1 || len(body) > maxEnvelopeSize || json.Unmarshal(body, &x) != nil {
		return Catalog{}, Checkpoint{}, errors.New("invalid release envelope")
	}
	if historical {
		var stamp Catalog
		if len(x.Catalog) > MaxFeed || json.Unmarshal(x.Catalog, &stamp) != nil || stamp.Issued.After(now) {
			return Catalog{}, Checkpoint{}, errors.New("invalid stored release timestamp")
		}
		// The current R2 publication remains the sequence checkpoint even
		// after clients stop accepting its expired validity window.
		now = stamp.Issued
	}
	return AcceptForSchema(x.Catalog, x.Signature, keys, schema, channel, Checkpoint{}, now)
}

func readPublication(ctx context.Context, store PublicationStore, key string) ([]byte, Object, error) {
	object, err := store.Get(ctx, key)
	if err != nil {
		return nil, Object{}, err
	}
	defer object.Body.Close()
	data, err := io.ReadAll(io.LimitReader(object.Body, maxEnvelopeSize+1))
	if err != nil || int64(len(data)) > maxEnvelopeSize {
		return nil, Object{}, errors.New("could not read current publication")
	}
	return data, object, nil
}

var strongETag = regexp.MustCompile(`^"[a-zA-Z0-9_-]{1,128}"$`)

// Publish releases an approved, pre-signed envelope to independent storage.
// It accepts public trust material only. It never signs or creates a bucket.
func Publish(ctx context.Context, store PublicationStore, keys []ed25519.PublicKey, req PublishRequest, clock func() time.Time) (PublishResult, error) {
	var result PublishResult
	now := clock()
	if req.Schema == "" {
		req.Schema = Schema
	}
	catalogPrefix := "catalogs/"
	switch req.Schema {
	case Schema:
		if len(req.PackageKeys) != 0 || (!req.Withdraw && req.VerifySetupPublisher == nil) {
			return result, errors.New("explicit Authenticode publisher verification required")
		}
	case SelfSignedSchema:
		if req.VerifySetupPublisher != nil || len(req.PackageKeys) == 0 || len(req.PackageKeys) > 2 {
			return result, errors.New("independent Ed25519 Setup trust required")
		}
		for i, key := range req.PackageKeys {
			if len(key) != ed25519.PublicKeySize || bytes.Equal(key, req.ReviewKey) ||
				(i > 0 && bytes.Equal(key, req.PackageKeys[i-1])) {
				return result, errors.New("invalid Ed25519 Setup key scope")
			}
			for _, keyring := range [][]ed25519.PublicKey{keys, req.PreviousKeys} {
				for _, catalogKey := range keyring {
					if bytes.Equal(key, catalogKey) {
						return result, errors.New("Setup signing and catalog keys must be different")
					}
				}
			}
		}
		catalogPrefix = "self-signed/catalogs/"
	default:
		return result, errors.New("invalid publication trust scope")
	}
	if (req.Channel != "stable" && req.Channel != "internal") || req.Floor == 0 ||
		(req.Initialize && (req.Previous != "" || len(req.PreviousKeys) != 0 || req.Recovery != nil)) || (!req.Initialize && !shaRE.MatchString(req.Previous)) ||
		(req.Initialize && req.Withdraw) || (req.Withdraw == (req.Setup != nil)) {
		return result, errors.New("explicit publication scope, floor and reviewed digests required")
	}
	for _, keyring := range [][]ed25519.PublicKey{keys, req.PreviousKeys} {
		for _, key := range keyring {
			if bytes.Equal(key, req.ReviewKey) {
				return result, errors.New("review and release keys must be different")
			}
		}
	}
	requestedTrust, err := recoveryPublicationTrust(req, keys)
	if err != nil {
		return result, err
	}
	approval, err := verifyApproval(req.Approval, req.ReviewKey, now)
	if err != nil {
		return result, err
	}
	catalog, selected, err := authenticateEnvelopeForSchema(req.Envelope, keys, req.Schema, req.Channel, now, false)
	if err != nil {
		return result, err
	}
	if selected.CatalogSHA256 != approval.Digest || selected.Sequence != approval.Sequence ||
		approval.Audience != req.Audience || approval.Channel != req.Channel || approval.Withdraw != req.Withdraw ||
		selected.Sequence < req.Floor || req.Withdraw != (catalog.Release == nil) {
		return result, errors.New("publication differs from reviewed scope")
	}
	if catalog.Release != nil {
		if req.Schema == SelfSignedSchema {
			err = VerifyPackageClaim(req.Channel, *catalog.Release, req.PackageKeys)
		} else {
			err = req.VerifySetupPublisher(catalog.Release.PublisherSHA256)
		}
		if err != nil {
			return result, err
		}
	}
	result = PublishResult{req.Channel, selected.Sequence, selected.CatalogSHA256, req.Withdraw, approval.Revision}
	catalogKey := catalogPrefix + req.Channel + ".json"
	active, object, err := readPublication(ctx, store, catalogKey)
	alreadyPublished := false
	switch {
	case err == nil:
		storedTrust, trustErr := readPublicationTrust(object.Metadata)
		if trustErr != nil {
			return PublishResult{}, trustErr
		}
		recovering, trustErr := permitPublicationTrust(storedTrust, requestedTrust, req.Withdraw)
		if trustErr != nil {
			return PublishResult{}, trustErr
		}
		old, previous, err := authenticateEnvelopeForSchema(active, keys, req.Schema, req.Channel, now, true)
		currentSignedByActiveKey := err == nil
		if err != nil && len(req.PreviousKeys) > 0 {
			old, previous, err = authenticateEnvelopeForSchema(active, req.PreviousKeys, req.Schema, req.Channel, now, true)
			if err == nil && previous.CatalogSHA256 != req.Previous {
				return PublishResult{}, ErrConcurrentPublish
			}
		}
		if err != nil {
			return PublishResult{}, fmt.Errorf("invalid current publication: %w", err)
		}
		if recovering {
			if currentSignedByActiveKey {
				return PublishResult{}, errors.New("recovery must retire the previous publication signer")
			}
			for _, activeKey := range keys {
				for _, former := range req.PreviousKeys {
					if bytes.Equal(activeKey, former) {
						return PublishResult{}, errors.New("recovery keysets must be disjoint")
					}
				}
			}
		}
		alreadyPublished = !recovering && currentSignedByActiveKey && previous == selected
		if !alreadyPublished {
			if req.Initialize || !strongETag.MatchString(object.ETag) || previous.CatalogSHA256 != req.Previous ||
				previous == selected || (!recovering && selected.Sequence <= previous.Sequence) {
				return PublishResult{}, ErrConcurrentPublish
			}
			if !req.Withdraw && old.Release != nil && old.Release.Version != catalog.Release.Version {
				newer, err := IsNewer(catalog.Release.Version, old.Release.Version)
				if err != nil || !newer {
					return PublishResult{}, errors.New("publication would downgrade the current version")
				}
			}
			if !req.Withdraw && old.Release != nil && old.Release.Version == catalog.Release.Version &&
				(old.Release.PackageSHA256 != catalog.Release.PackageSHA256 || old.Release.PublisherSHA256 != catalog.Release.PublisherSHA256 || old.Release.Commit != catalog.Release.Commit) {
				return PublishResult{}, errors.New("an existing version cannot point to a different build")
			}
		}
	case errors.Is(err, ErrObjectMissing) && req.Initialize:
		object.ETag = ""
	default:
		return PublishResult{}, err
	}
	if !req.Withdraw {
		if err := storeSetup(ctx, store, req.Setup, *catalog.Release); err != nil {
			return PublishResult{}, err
		}
	}
	if alreadyPublished {
		return result, nil
	}
	if finished := clock(); !finished.Before(catalog.Expires) || !finished.Before(approval.Expires) {
		return PublishResult{}, errors.New("approved catalog expired before publication")
	}
	envelopeDigest := sha256.Sum256(req.Envelope)
	if err := store.Put(ctx, catalogKey, bytes.NewReader(req.Envelope), PutOptions{
		Match: object.ETag, ContentType: "application/json", Cache: "no-store", Bytes: int64(len(req.Envelope)), SHA256: hex.EncodeToString(envelopeDigest[:]),
		Metadata: requestedTrust.metadata(selected.CatalogSHA256, approval.Revision),
	}); err != nil {
		// A lost reply can follow a successful commit. Reconcile against
		// actual signed contents; never retry with a new precondition here.
		current, object, readErr := readPublication(ctx, store, catalogKey)
		_, installed, verifyErr := authenticateEnvelopeForSchema(current, keys, req.Schema, req.Channel, now, true)
		trust, trustErr := readPublicationTrust(object.Metadata)
		if readErr != nil || verifyErr != nil || installed != selected || trustErr != nil || trust != requestedTrust {
			return PublishResult{}, err
		}
	}
	return result, nil
}

func storeSetup(ctx context.Context, store PublicationStore, body io.ReadSeeker, release Release) error {
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := release.VerifyPackage(body); err != nil {
		return err
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	key := "packages/" + release.PackageSHA256 + ".exe"
	err := store.Put(ctx, key, body, PutOptions{
		ContentType: "application/octet-stream", Cache: "public, max-age=31536000, immutable", Bytes: release.Bytes, SHA256: release.PackageSHA256,
		Metadata: map[string]string{"sha256": release.PackageSHA256},
	})
	if err == nil {
		return nil
	}
	// The immutable object may already exist, or a write reply may be lost.
	object, readErr := store.Get(ctx, key)
	if readErr != nil {
		return err
	}
	defer object.Body.Close()
	if object.SHA256 != release.PackageSHA256 {
		return errors.New("stored Setup object does not have its content-address metadata")
	}
	return release.VerifyPackage(object.Body)
}
