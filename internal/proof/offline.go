package proof

// Offline activation is a separate cryptographic protocol. These primitives
// neither authorize a card nor consume a request. The issuer must perform
// the authoritative card/binding transaction and replay checks before signing.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"time"
)

const OfflineRequestTTL = 24 * time.Hour
const OfflineGrantTTL = 7 * 24 * time.Hour
const offlineRequestDomain = "CHEZHI/OFFLINE-REQUEST/V1\x00"
const offlineGrantDomain = "CHEZHI/OFFLINE-BOOTSTRAP/V1\x00"

var ErrOfflineGrantExpired = errors.New("offline grant has expired")
var ErrOfflineGrantClock = errors.New("current time precedes the signed offline grant")

// OfflineRequest contains no card secret. The device signs the canonical
// transcript with its existing enrolled P-256 key.
type OfflineRequest struct {
	Scope Scope
	PublicKey [65]byte
	Nonce Digest
	IssuedAt int64
}

func NewOfflineRequest(scope Scope, public []byte, now time.Time) (OfflineRequest, error) {
	var q OfflineRequest
	if _, _, err := DevicePublicKey(public); err != nil {
		return q, err
	}
	q.Scope, q.IssuedAt = scope, now.Unix()
	copy(q.PublicKey[:], public)
	if _, err := rand.Read(q.Nonce[:]); err != nil {
		return OfflineRequest{}, err
	}
	if _, err := q.Transcript(); err != nil {
		return OfflineRequest{}, err
	}
	return q, nil
}

func (q OfflineRequest) Transcript() ([]byte, error) {
	if !q.Scope.valid() || q.Nonce == (Digest{}) || !validTime(q.IssuedAt) {
		return nil, ErrInvalid
	}
	if _, _, err := DevicePublicKey(q.PublicKey[:]); err != nil {
		return nil, err
	}
	b := q.Scope.appendTo([]byte(offlineRequestDomain))
	b = append(b, q.PublicKey[:]...)
	b = append(b, q.Nonce[:]...)
	return appendInt(b, q.IssuedAt), nil
}

// VerifyOfflineRequest accepts canonical low-S P1363 signatures only. The
// issuer must also authenticate the operator, verify card eligibility, and
// atomically enforce nonce uniqueness and binding in shared durable storage.
func VerifyOfflineRequest(q OfflineRequest, expected Scope, signature []byte, now time.Time) error {
	if q.Scope != expected || len(signature) != 64 || !validTime(now.Unix()) ||
		now.Unix() < q.IssuedAt || now.Unix()-q.IssuedAt >= int64(OfflineRequestTTL/time.Second) {
		return ErrInvalid
	}
	b, err := q.Transcript()
	if err != nil {
		return err
	}
	key, _, err := DevicePublicKey(q.PublicKey[:])
	if err != nil {
		return err
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	h := sha256.Sum256(b)
	if s.Sign() <= 0 || s.Cmp(half) > 0 || !ecdsa.Verify(key, h[:], r, s) {
		return ErrInvalid
	}
	return nil
}

// OfflineGrant grants only bounded bootstrap, never an online credential.
// Nonce binds the signed request (or a future independently defined refresh
// exchange). License expiry zero means perpetual card, not perpetual grant.
type OfflineGrant struct {
	Scope Scope
	License LicenseID
	Device Digest
	KeyID Digest
	Nonce Digest
	Revision uint64
	IssuedAt int64
	ExpiresAt int64
	LicenseExpiresAt int64
}

func (g OfflineGrant) Transcript() ([]byte, error) {
	if !g.Scope.valid() || g.License == (LicenseID{}) || g.Device == (Digest{}) ||
		g.KeyID == (Digest{}) || g.Nonce == (Digest{}) || g.Revision == 0 || g.Revision > 1<<63-1 ||
		!validTime(g.IssuedAt) || !validTime(g.ExpiresAt) || g.ExpiresAt <= g.IssuedAt ||
		g.ExpiresAt-g.IssuedAt > int64(OfflineGrantTTL/time.Second) ||
		(g.LicenseExpiresAt != 0 && (!validTime(g.LicenseExpiresAt) || g.ExpiresAt > g.LicenseExpiresAt)) {
		return nil, ErrInvalid
	}
	b := g.Scope.appendTo([]byte(offlineGrantDomain))
	b = append(b, g.License[:]...)
	b = append(b, g.Device[:]...)
	b = append(b, g.KeyID[:]...)
	b = append(b, g.Nonce[:]...)
	b = binary.BigEndian.AppendUint64(b, g.Revision)
	b = appendInt(b, g.IssuedAt)
	b = appendInt(b, g.ExpiresAt)
	return appendInt(b, g.LicenseExpiresAt), nil
}

// SignOfflineGrant is a cryptographic primitive, not an issuer. Call only
// with claims derived from an authorized transaction. Never expose a signing
// endpoint taking these claims directly from an unauthenticated client.
func SignOfflineGrant(g OfflineGrant, private ed25519.PrivateKey) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	canonical := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	if !canonical.Equal(private) || g.KeyID != sha256.Sum256(canonical[ed25519.SeedSize:]) {
		return nil, ErrInvalid
	}
	b, err := g.Transcript()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(canonical, b), nil
}

// EncodeOfflineRequest and EncodeOfflineGrant use exact binary transcripts
// followed by their fixed-size signatures. No JSON parser ambiguity.
func EncodeOfflineRequest(q OfflineRequest, signature []byte) ([]byte, error) {
	b, err := q.Transcript()
	if err != nil || len(signature) != 64 {
		return nil, ErrInvalid
	}
	return append(b, signature...), nil
}

func EncodeOfflineGrant(g OfflineGrant, signature []byte) ([]byte, error) {
	b, err := g.Transcript()
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrInvalid
	}
	return append(b, signature...), nil
}

// OfflineRequest wire data is untrusted until VerifyOfflineRequest succeeds.
func ParseOfflineRequest(raw []byte, expected Scope) (OfflineRequest, []byte, error) {
	var q OfflineRequest
	if !expected.valid() {
		return q, nil, ErrInvalid
	}
	prefix := expected.appendTo([]byte(offlineRequestDomain))
	if len(raw) != len(prefix)+65+32+8+64 || !bytes.HasPrefix(raw, prefix) {
		return q, nil, ErrInvalid
	}
	b := raw[len(prefix):]
	q.Scope = expected
	copy(q.PublicKey[:], b[:65])
	copy(q.Nonce[:], b[65:97])
	q.IssuedAt = int64(binary.BigEndian.Uint64(b[97:105]))
	if _, err := q.Transcript(); err != nil {
		return OfflineRequest{}, nil, err
	}
	return q, append([]byte(nil), b[105:]...), nil
}

// OfflineGrant wire data is untrusted until VerifyOfflineGrant succeeds.
func ParseOfflineGrant(raw []byte, expected Scope) (OfflineGrant, []byte, error) {
	var g OfflineGrant
	if !expected.valid() {
		return g, nil, ErrInvalid
	}
	prefix := expected.appendTo([]byte(offlineGrantDomain))
	if len(raw) != len(prefix)+12+32*3+8*4+ed25519.SignatureSize || !bytes.HasPrefix(raw, prefix) {
		return g, nil, ErrInvalid
	}
	b := raw[len(prefix):]
	g.Scope = expected
	copy(g.License[:], b[:12])
	copy(g.Device[:], b[12:44])
	copy(g.KeyID[:], b[44:76])
	copy(g.Nonce[:], b[76:108])
	g.Revision = binary.BigEndian.Uint64(b[108:116])
	g.IssuedAt = int64(binary.BigEndian.Uint64(b[116:124]))
	g.ExpiresAt = int64(binary.BigEndian.Uint64(b[124:132]))
	g.LicenseExpiresAt = int64(binary.BigEndian.Uint64(b[132:140]))
	if _, err := g.Transcript(); err != nil {
		return OfflineGrant{}, nil, err
	}
	return g, append([]byte(nil), b[140:]...), nil
}

// VerifyOfflineGrant requires independently provisioned scope, key, device
// fingerprint and expected request nonce. expectedLicense may be zero ONLY
// for first explicit import of a pending enrollment. Callers must prove
// possession of the device key, persist the selected license/revision and
// nonce, and enforce time/rollback and denial checkpoints separately.
// The minimum revision cannot by itself detect offline server revocation.
func VerifyOfflineGrant(g OfflineGrant, expected Scope, expectedLicense LicenseID, device, nonce Digest,
	minRevision uint64, trusted ed25519.PublicKey, signature []byte, now time.Time) error {
	if !validTime(now.Unix()) || len(trusted) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize ||
		nonce == (Digest{}) || device == (Digest{}) || g.Scope != expected ||
		(expectedLicense != (LicenseID{}) && g.License != expectedLicense) ||
		g.Device != device || g.Nonce != nonce || g.Revision < minRevision ||
		g.KeyID != sha256.Sum256(trusted) {
		return ErrInvalid
	}
	b, err := g.Transcript()
	if err != nil || !ed25519.Verify(trusted, b, signature) {
		return ErrInvalid
	}
	if now.Unix() < g.IssuedAt {
		return ErrOfflineGrantClock
	}
	if now.Unix() >= g.ExpiresAt {
		return ErrOfflineGrantExpired
	}
	return nil
}
