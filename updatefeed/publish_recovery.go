package updatefeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
)

// PublicationRecovery contains only an independently distributed public key
// and signed recovery grant. Normal publication in that epoch must keep
// presenting the exact grant.
type PublicationRecovery struct {
	Authority ed25519.PublicKey
	Grant     []byte
	Signature []byte
}

type publicationTrust struct {
	epoch            uint64
	authority, grant string
}

func recoveryPublicationTrust(req PublishRequest, keys []ed25519.PublicKey) (publicationTrust, error) {
	if req.Recovery == nil {
		return publicationTrust{}, nil
	}
	recovery := req.Recovery
	if bytes.Equal(recovery.Authority, req.ReviewKey) {
		return publicationTrust{}, errors.New("recovery authority must be independent of the approval key")
	}
	for _, previous := range req.PreviousKeys {
		if bytes.Equal(recovery.Authority, previous) {
			return publicationTrust{}, errors.New("recovery authority must be independent of historical catalog keys")
		}
	}
	grant, digest, err := VerifyRecoveryForSchema(recovery.Grant, recovery.Signature, recovery.Authority,
		req.Schema, req.Channel, req.Floor, keys, req.PackageKeys)
	if err != nil {
		return publicationTrust{}, err
	}
	authority := sha256.Sum256(recovery.Authority)
	return publicationTrust{grant.Epoch, hex.EncodeToString(authority[:]), digest}, nil
}

func readPublicationTrust(metadata map[string]string) (publicationTrust, error) {
	epoch, authority, grant := metadata["recovery-epoch"], metadata["recovery-authority"], metadata["recovery-grant"]
	if epoch == "" && authority == "" && grant == "" {
		return publicationTrust{}, nil
	}
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || n < 2 || !shaRE.MatchString(authority) || !shaRE.MatchString(grant) {
		return publicationTrust{}, errors.New("invalid publication recovery metadata")
	}
	return publicationTrust{n, authority, grant}, nil
}

func permitPublicationTrust(stored, requested publicationTrust, withdraw bool) (bool, error) {
	if stored == requested {
		return false, nil
	}
	if !withdraw || stored.epoch >= requested.epoch || (stored.authority != "" && stored.authority != requested.authority) {
		return false, errors.New("publication recovery epoch or authority conflict")
	}
	return true, nil
}

func (trust publicationTrust) metadata(digest string, revision uint64) map[string]string {
	fields := map[string]string{"catalog-sha256": digest, "review-revision": strconv.FormatUint(revision, 10)}
	if trust.epoch != 0 {
		fields["recovery-epoch"] = strconv.FormatUint(trust.epoch, 10)
		fields["recovery-authority"] = trust.authority
		fields["recovery-grant"] = trust.grant
	}
	return fields
}
