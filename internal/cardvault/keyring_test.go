package cardvault

import (
	"bytes"
	"errors"
	"testing"
)

func TestKeyRingRotation(t *testing.T) {
	old := bytes.Repeat([]byte{7}, 32)
	next := bytes.Repeat([]byte{9}, 32)
	ctx, raw := issued(t)
	before, err := NewKeyRing(old)
	if err != nil {
		t.Fatal(err)
	}
	first, err := before.Seal(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	after, err := NewKeyRing(next, old)
	if err != nil {
		t.Fatal(err)
	}
	second, err := after.Seal(ctx, raw)
	if err != nil || second.KeyID == first.KeyID {
		t.Fatal("rotation did not select the new active key")
	}
	if !after.Covers([][16]byte{first.KeyID, second.KeyID}) {
		t.Fatal("historical key unavailable")
	}
	for _, record := range []Record{first, second} {
		if got, err := after.Open(ctx, record); err != nil || got != raw {
			t.Fatal("rotation lost a card")
		}
	}
	if got, err := before.Open(ctx, second); got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown key accepted")
	}
	retired, err := NewKeyRing(next)
	if err != nil {
		t.Fatal(err)
	}
	if retired.Covers([][16]byte{first.KeyID, second.KeyID}) {
		t.Fatal("missing referenced key not detected")
	}
	if got, err := retired.Open(ctx, first); got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("retired key accepted")
	}
	tampered := first
	tampered.KeyID = second.KeyID
	if got, err := after.Open(ctx, tampered); got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("substituted key ID accepted")
	}
}

func TestKeyRingRejectsInvalidConfiguration(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for _, retained := range [][][]byte{{key}, {nil}, {make([]byte, 32)}, make([][]byte, 16)} {
		if r, err := NewKeyRing(key, retained...); r != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid retained configuration accepted")
		}
	}
	var r *KeyRing
	ctx, raw := issued(t)
	if r.Covers(nil) {
		t.Fatal("nil ring covers inventory")
	}
	if _, err := r.Seal(ctx, raw); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil ring sealed")
	}
	if got, err := r.Open(ctx, Record{}); got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil ring opened")
	}
}
