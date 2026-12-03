package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

const RecoverySchema = "chezhi.windows-update-recovery.v1"
const SelfSignedRecoverySchema = "chezhi.windows-update-recovery.self-signed.v1"
const MaxRecoveryGrant = 1024

// RecoveryGrant authorizes a new replay epoch with a specific clean keyset.
type RecoveryGrant struct {
	Schema      string   `json:"schema"`
	Channel     string   `json:"channel"`
	Epoch       uint64   `json:"epoch"`
	Floor       uint64   `json:"floor"`
	CatalogKeys []string `json:"catalog_keys"`
	PackageKeys []string `json:"package_keys,omitempty"`
}

// VerifyRecovery requires an independently pinned recovery authority. It
// never accepts a grant signed by a catalog key.
func VerifyRecovery(raw, signature []byte, authority ed25519.PublicKey, channel string, floor uint64, keys []ed25519.PublicKey) (RecoveryGrant, string, error) {
	return VerifyRecoveryForSchema(raw, signature, authority, Schema, channel, floor, keys, nil)
}

// VerifyRecoveryForSchema binds recovery to the build's catalog scope and key
// rings, including the separate Setup key in the self-signed scope.
func VerifyRecoveryForSchema(raw, signature []byte, authority ed25519.PublicKey, schema, channel string, floor uint64, keys, packageKeys []ed25519.PublicKey) (RecoveryGrant, string, error) {
	expected := RecoverySchema
	switch schema {
	case Schema:
		if len(packageKeys) != 0 {
			return RecoveryGrant{}, "", errors.New("unexpected recovery package keys")
		}
	case SelfSignedSchema:
		expected = SelfSignedRecoverySchema
		if len(packageKeys) < 1 || len(packageKeys) > 2 {
			return RecoveryGrant{}, "", errors.New("invalid recovery package key scope")
		}
	default:
		return RecoveryGrant{}, "", errors.New("invalid recovery trust scope")
	}
	if len(raw) == 0 || len(raw) > MaxRecoveryGrant || len(authority) != ed25519.PublicKeySize ||
		len(signature) != ed25519.SignatureSize || !ed25519.Verify(authority, raw, signature) {
		return RecoveryGrant{}, "", errors.New("invalid recovery authority signature")
	}
	var grant RecoveryGrant
	if err := json.Unmarshal(raw, &grant); err != nil {
		return RecoveryGrant{}, "", errors.New("invalid recovery grant")
	}
	canonical, err := json.Marshal(grant)
	if err != nil || !bytes.Equal(raw, canonical) || grant.Schema != expected || grant.Epoch < 2 ||
		(channel != "internal" && channel != "stable") || grant.Channel != channel || grant.Floor != floor ||
		floor == 0 || len(keys) < 1 || len(keys) > 2 || len(grant.CatalogKeys) != len(keys) ||
		len(grant.PackageKeys) != len(packageKeys) {
		return RecoveryGrant{}, "", errors.New("recovery grant scope does not match build")
	}
	for i, key := range packageKeys {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, authority) ||
			grant.PackageKeys[i] != hex.EncodeToString(key) ||
			(i > 0 && grant.PackageKeys[i] == grant.PackageKeys[i-1]) {
			return RecoveryGrant{}, "", errors.New("invalid recovery package key set")
		}
		for _, catalogKey := range keys {
			if bytes.Equal(key, catalogKey) {
				return RecoveryGrant{}, "", errors.New("recovery keys have overlapping roles")
			}
		}
	}
	for i, key := range keys {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, authority) ||
			grant.CatalogKeys[i] != hex.EncodeToString(key) ||
			(i > 0 && strings.EqualFold(grant.CatalogKeys[i], grant.CatalogKeys[i-1])) {
			return RecoveryGrant{}, "", errors.New("invalid recovery catalog key set")
		}
	}
	hash := sha256.Sum256(raw)
	return grant, hex.EncodeToString(hash[:]), nil
}
