package cardvault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"chezhi.local/licenseprototype/internal/license"
)

func issued(t *testing.T) (Context, string) {
	t.Helper()
	raw, hash, _, err := license.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var ctx Context
	ctx.Deployment[0] = 1
	if _, err := hex.Decode(ctx.Hash[:], []byte(hash)); err != nil {
		t.Fatal(err)
	}
	copy(ctx.CardID[:], ctx.Hash[:])
	return ctx, raw
}

func TestVaultRoundTripAfterRestart(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	ctx, raw := issued(t)
	first, _ := New(key)
	restarted, _ := New(key)
	record, err := first.Seal(ctx, raw)
	if err != nil || bytes.Contains(record.Ciphertext[:], []byte(raw)) {
		t.Fatal("issued key was not sealed")
	}
	another, err := first.Seal(ctx, raw)
	if err != nil || another.Nonce == record.Nonce || another.Ciphertext == record.Ciphertext {
		t.Fatal("records must use different random nonces")
	}
	if recovered, err := restarted.Open(ctx, record); err != nil || recovered != raw {
		t.Fatal("restart could not open issued key")
	}
}

func TestVaultRejectsInvalidInputsAndContexts(t *testing.T) {
	for _, invalid := range [][]byte{nil, make([]byte, 32), make([]byte, 33)} {
		if _, err := New(invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("bad key accepted")
		}
	}
	v, _ := New(bytes.Repeat([]byte{7}, 32))
	wrongVault, _ := New(bytes.Repeat([]byte{9}, 32))
	ctx, raw := issued(t)
	record, err := v.Seal(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	otherCard, otherRaw := issued(t)
	if _, err := v.Seal(ctx, otherRaw); !errors.Is(err, ErrInvalid) {
		t.Fatal("unrelated key accepted")
	}
	otherDeployment := ctx
	otherDeployment.Deployment[0]++
	badID := ctx
	badID.CardID[0]++
	tampered := record
	tampered.Ciphertext[0]++
	wrongNonce := record
	wrongNonce.Nonce[0]++
	unknownID := record
	unknownID.KeyID[0]++
	for _, tc := range []struct {
		v   *Vault
		ctx Context
		r   Record
	}{
		{wrongVault, ctx, record}, {v, otherCard, record}, {v, otherDeployment, record},
		{v, badID, record}, {v, ctx, tampered}, {v, ctx, wrongNonce}, {v, ctx, unknownID},
		{nil, ctx, record},
	} {
		if value, err := tc.v.Open(tc.ctx, tc.r); value != "" || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid record revealed material")
		}
	}
}
