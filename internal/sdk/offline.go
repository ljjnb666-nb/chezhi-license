package sdk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

// offlineDevice verifies the existing P-256 provider; it never creates or
// exports a device private key.
func offlineDevice(device crypto.Signer) ([]byte, proof.Digest, error) {
	if device == nil {
		return nil, proof.Digest{}, proof.ErrInvalid
	}
	key, ok := device.Public().(*ecdsa.PublicKey)
	if !ok || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil ||
		!elliptic.P256().IsOnCurve(key.X, key.Y) {
		return nil, proof.Digest{}, proof.ErrInvalid
	}
	point := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	return point, sha256.Sum256(point), nil
}

func offlineSign(device crypto.Signer, point, transcript []byte) ([]byte, error) {
	digest := sha256.Sum256(transcript)
	der, err := device.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil || len(der) > 80 {
		return nil, proof.ErrInvalid
	}
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &rs)
	if err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
		return nil, proof.ErrInvalid
	}
	key, _, err := proof.DevicePublicKey(point)
	if err != nil || !ecdsa.Verify(key, digest[:], rs.R, rs.S) {
		return nil, proof.ErrInvalid
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	if rs.S.Cmp(half) > 0 {
		rs.S.Sub(key.Params().N, rs.S)
	}
	sig := make([]byte, 64)
	rs.R.FillBytes(sig[:32])
	rs.S.FillBytes(sig[32:])
	return sig, nil
}

// CreateOfflineRequest produces a device-signed request with no card secret.
// The caller must retain the pending nonce across restart before exporting.
func CreateOfflineRequest(scope proof.Scope, device crypto.Signer, now time.Time) ([]byte, proof.Digest, error) {
	point, _, err := offlineDevice(device)
	if err != nil {
		return nil, proof.Digest{}, err
	}
	q, err := proof.NewOfflineRequest(scope, point, now)
	if err != nil {
		return nil, proof.Digest{}, err
	}
	b, err := q.Transcript()
	if err != nil {
		return nil, proof.Digest{}, err
	}
	sig, err := offlineSign(device, point, b)
	if err != nil {
		return nil, proof.Digest{}, err
	}
	if err := proof.VerifyOfflineRequest(q, scope, sig, now); err != nil {
		return nil, proof.Digest{}, err
	}
	raw, err := proof.EncodeOfflineRequest(q, sig)
	return raw, q.Nonce, err
}

// CheckOfflineGrant checks signed bytes and fresh possession of the actual
// local device key, not merely a copied public key. It deliberately does not
// implement durable checkpointing, time rollback detection or session
// admission. A caller must enforce those policies before allowing any action.
func CheckOfflineGrant(c Config, raw []byte, expectedLicense proof.LicenseID, pendingNonce proof.Digest,
	minRevision uint64, device crypto.Signer, now time.Time) (proof.OfflineGrant, error) {
	scope := proof.Scope{Deployment: c.Deployment, Product: "chezhi"}
	point, fingerprint, err := offlineDevice(device)
	if err != nil {
		return proof.OfflineGrant{}, err
	}
	g, sig, err := proof.ParseOfflineGrant(raw, scope)
	if err != nil {
		return proof.OfflineGrant{}, err
	}
	if err := proof.VerifyOfflineGrant(g, scope, expectedLicense, fingerprint, pendingNonce,
		minRevision, c.TrustedKey, sig, now); err != nil {
		return proof.OfflineGrant{}, err
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return proof.OfflineGrant{}, err
	}
	b := append([]byte("CHEZHI/LOCAL-DEVICE-POSSESSION/V1\x00"), challenge[:]...)
	digest := sha256.Sum256(raw)
	b = append(b, digest[:]...)
	if _, err := offlineSign(device, point, b); err != nil {
		return proof.OfflineGrant{}, err
	}
	return g, nil
}

// CheckOfflineGrantForRevalidation binds a previously imported grant to the
// locally supplied card hash used by the existing V2 online protocol.
// A license ID is the first 12 bytes of the authoritative card hash. Matching
// it is only a local correlation check, not online authorization. The server
// must still verify the full card hash, fresh device proof and current state.
// The caller must separately enforce durable time and denial checkpoints.
// Never send the raw card or its hash in the offline request file.
func CheckOfflineGrantForRevalidation(c Config, raw []byte, expectedLicense proof.LicenseID,
	cardHash proof.Digest, consumedNonce proof.Digest, minRevision uint64,
	device crypto.Signer, now time.Time) (proof.OfflineGrant, error) {
	if expectedLicense == (proof.LicenseID{}) || cardHash == (proof.Digest{}) || minRevision == 0 {
		return proof.OfflineGrant{}, proof.ErrInvalid
	}
	var cardID proof.LicenseID
	copy(cardID[:], cardHash[:len(cardID)])
	if cardID != expectedLicense {
		return proof.OfflineGrant{}, proof.ErrInvalid
	}
	return CheckOfflineGrant(c, raw, expectedLicense, consumedNonce, minRevision, device, now)
}
