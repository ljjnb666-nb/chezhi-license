package updatefeed

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

const packageSignatureDomain = "chezhi.windows-update.setup-ed25519.v1"

var packageSignatureRE = regexp.MustCompile(`^[a-f0-9]{128}$`)

type packageClaim struct {
	Domain  string `json:"domain"`
	Channel string `json:"channel"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
}

func selfSignedClaim(channel string, release Release) ([]byte, error) {
	if (channel != "stable" && channel != "internal") || !versionRE.MatchString(release.Version) ||
		!commitRE.MatchString(release.Commit) || !shaRE.MatchString(release.PackageSHA256) ||
		release.Bytes < 1 || release.Bytes > MaxPackage || release.PublisherSHA256 != "" {
		return nil, errors.New("invalid Ed25519 package claim")
	}
	return json.Marshal(packageClaim{packageSignatureDomain, channel, release.Version,
		release.Commit, release.PackageSHA256, release.Bytes})
}

// SignPackageClaim signs the inspected Setup bytes' digest and their release
// identity. This uses an independently provisioned package signing key.
func SignPackageClaim(channel string, release Release, key ed25519.PrivateKey) (string, error) {
	claim, err := selfSignedClaim(channel, release)
	if err != nil || len(key) != ed25519.PrivateKeySize || release.PackageSignature != "" {
		return "", errors.New("invalid Ed25519 package signing input")
	}
	return hex.EncodeToString(ed25519.Sign(key, claim)), nil
}

// VerifyPackageClaim verifies the signed identity. The caller must also verify
// the actual Setup length and digest before staging or installing it.
func VerifyPackageClaim(channel string, release Release, keys []ed25519.PublicKey) error {
	claim, err := selfSignedClaim(channel, release)
	if err != nil || !packageSignatureRE.MatchString(release.PackageSignature) {
		return errors.New("invalid Ed25519 package proof")
	}
	signature, err := hex.DecodeString(release.PackageSignature)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, claim, signature) {
			return nil
		}
	}
	return errors.New("untrusted Ed25519 package proof")
}
