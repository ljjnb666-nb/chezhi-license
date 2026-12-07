package cardvault

// KeyRing is immutable after construction. The active key alone seals new
// cards; retained keys can open historical records by their exact key ID.
// No trial decryption, implicit retirement, or automatic key generation.
type KeyRing struct {
	active *Vault
	keys   map[[16]byte]*Vault
}

func NewKeyRing(active []byte, retained ...[]byte) (*KeyRing, error) {
	if len(retained) > 15 {
		return nil, ErrInvalid
	}
	v, err := New(active)
	if err != nil {
		return nil, ErrInvalid
	}
	r := &KeyRing{active: v, keys: map[[16]byte]*Vault{v.id: v}}
	for _, key := range retained {
		old, err := New(key)
		if err != nil {
			return nil, ErrInvalid
		}
		if _, exists := r.keys[old.id]; exists {
			return nil, ErrInvalid
		}
		r.keys[old.id] = old
	}
	return r, nil
}

func (r *KeyRing) Seal(ctx Context, raw string) (Record, error) {
	if r == nil || r.active == nil {
		return Record{}, ErrInvalid
	}
	return r.active.Seal(ctx, raw)
}

func (r *KeyRing) Open(ctx Context, record Record) (string, error) {
	if r == nil {
		return "", ErrInvalid
	}
	v := r.keys[record.KeyID]
	if v == nil {
		return "", ErrInvalid
	}
	return v.Open(ctx, record)
}

// Covers reports whether all referenced key IDs remain available. The caller
// must enumerate the authoritative database and backup inventory before any
// retirement. An ID match alone is not a substitute for authenticated checks.
func (r *KeyRing) Covers(ids [][16]byte) bool {
	if r == nil || r.active == nil {
		return false
	}
	for _, id := range ids {
		if r.keys[id] == nil {
			return false
		}
	}
	return true
}

// ActiveID returns only the public identifier used to bind the configured
// active key to database policy. It never exports secret key material.
func (r *KeyRing) ActiveID() ([16]byte, error) {
	if r == nil || r.active == nil {
		return [16]byte{}, ErrInvalid
	}
	return r.active.id, nil
}
