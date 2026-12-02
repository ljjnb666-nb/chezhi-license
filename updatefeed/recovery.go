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
const MaxRecoveryGrant = 1024

// RecoveryGrant authorizes a new replay epoch with a specific clean keyset.
type RecoveryGrant struct {
	Schema      string   `json:"schema"`
	Channel     string   `json:"channel"`
	Epoch       uint64   `json:"epoch"`
	Floor       uint64   `json:"floor"`
	CatalogKeys []string `json:"catalog_keys"`
}

// VerifyRecovery requires an independently pinned recovery authority. It
// never accepts a grant signed by a catalog key.
func VerifyRecovery(raw, signature []byte, authority ed25519.PublicKey, channel string, floor uint64, keys []ed25519.PublicKey) (RecoveryGrant, string, error) {
	if len(raw) == 0 || len(raw) > MaxRecoveryGrant || len(authority) != ed25519.PublicKeySize ||
		len(signature) != ed25519.SignatureSize || !ed25519.Verify(authority, raw, signature) {
		return RecoveryGrant{}, "", errors.New("invalid recovery authority signature")
	}
	var grant RecoveryGrant
	if err := json.Unmarshal(raw, &grant); err != nil {
		return RecoveryGrant{}, "", errors.New("invalid recovery grant")
	}
	canonical, err := json.Marshal(grant)
	if err != nil || !bytes.Equal(raw, canonical) || grant.Schema != RecoverySchema || grant.Epoch < 2 ||
		(channel != "internal" && channel != "stable") || grant.Channel != channel || grant.Floor != floor ||
		floor == 0 || len(keys) < 1 || len(keys) > 2 || len(grant.CatalogKeys) != len(keys) {
		return RecoveryGrant{}, "", errors.New("recovery grant scope does not match build")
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
