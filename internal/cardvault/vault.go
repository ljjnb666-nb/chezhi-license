// Package cardvault seals newly issued keys for optional owner-only recovery.
// It does not authorize access, expose an HTTP endpoint or write to storage.
package cardvault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"regexp"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

const (
	keyTextSize = 29
	nonceSize   = 12
	tagSize     = 16
)

// ErrInvalid intentionally does not describe or include key material.
var ErrInvalid = errors.New("invalid card recovery record")

var canonicalKey = regexp.MustCompile(`^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}(-[0-9ABCDEFGHJKMNPQRSTVWXYZ]{5}){4}$`)

// Context binds a saved key to the immutable identity of an issued card.
type Context struct {
	Deployment proof.Digest
	CardID     proof.LicenseID
	Hash       proof.Digest
}

// Record holds only an opaque key identifier, nonce and encrypted key.
type Record struct {
	KeyID      [16]byte
	Nonce      [nonceSize]byte
	Ciphertext [keyTextSize + tagSize]byte
}

type Vault struct {
	aead cipher.AEAD
	archive cipher.AEAD
	id   [16]byte
}

// New accepts only a separately generated AES-256 key. It does not load files,
// manage a key ring or validate that the caller stores the key separately.
func New(key []byte) (*Vault, error) {
	var zero [32]byte
	if len(key) != len(zero) || subtle.ConstantTimeCompare(key, zero[:]) == 1 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalid
	}
	h := sha256.New()
	h.Write([]byte("chezhi/card-vault/key-id/v1\x00"))
	h.Write(key)
	// Domain-separated archive encryption never shares record nonces or keys.
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("chezhi/card-vault/archive-key/v1\x00"))
	derived := mac.Sum(nil)
	defer clear(derived)
	archiveBlock, err := aes.NewCipher(derived)
	if err != nil { return nil, ErrInvalid }
	archive, err := cipher.NewGCM(archiveBlock)
	if err != nil { return nil, ErrInvalid }
	v := &Vault{aead: aead, archive: archive}
	copy(v.id[:], h.Sum(nil))
	return v, nil
}

func (v *Vault) associatedData(ctx Context) ([]byte, bool) {
	if v == nil || v.aead == nil || ctx.Deployment == (proof.Digest{}) ||
		subtle.ConstantTimeCompare(ctx.CardID[:], ctx.Hash[:len(ctx.CardID)]) != 1 {
		return nil, false
	}
	aad := append([]byte("chezhi/card-vault/record/v1\x00"), ctx.Deployment[:]...)
	aad = append(aad, ctx.CardID[:]...)
	aad = append(aad, ctx.Hash[:]...)
	return append(aad, v.id[:]...), true
}

func matches(raw string, hash proof.Digest) bool {
	return canonicalKey.MatchString(raw) &&
		subtle.ConstantTimeCompare([]byte(license.HashKey(raw)), []byte(hex.EncodeToString(hash[:]))) == 1
}

// Seal accepts the canonical key returned by license.GenerateKey.
func (v *Vault) Seal(ctx Context, raw string) (Record, error) {
	aad, ok := v.associatedData(ctx)
	if !ok || !matches(raw, ctx.Hash) {
		return Record{}, ErrInvalid
	}
	r := Record{KeyID: v.id}
	if _, err := rand.Read(r.Nonce[:]); err != nil {
		return Record{}, errors.New("card recovery encryption unavailable")
	}
	v.aead.Seal(r.Ciphertext[:0], r.Nonce[:], []byte(raw), aad)
	return r, nil
}

// Open authenticates the record and verifies the recovered key against the
// authority's current card digest. It returns no plaintext on failure.
func (v *Vault) Open(ctx Context, r Record) (string, error) {
	aad, ok := v.associatedData(ctx)
	if !ok || subtle.ConstantTimeCompare(v.id[:], r.KeyID[:]) != 1 {
		return "", ErrInvalid
	}
	raw, err := v.aead.Open(nil, r.Nonce[:], r.Ciphertext[:], aad)
	if err != nil {
		return "", ErrInvalid
	}
	defer clear(raw)
	if !matches(string(raw), ctx.Hash) {
		return "", ErrInvalid
	}
	return string(raw), nil
}
