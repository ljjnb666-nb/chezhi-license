package main

import (
	"io"
	"os"
	"path/filepath"

	"chezhi.local/licenseprototype/internal/cardvault"
)

// Candidate loader: callers must supply paths in a trusted, access-controlled
// directory. No environment variables or production startup hooks are added.
// Binary files contain exactly 32 independently generated random bytes.
func readCardRecoveryKey(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, cardvault.ErrInvalid
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() != 32 {
		return nil, cardvault.ErrInvalid
	}
	f, err := openCardRecoveryKey(path)
	if err != nil {
		return nil, cardvault.ErrInvalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || info.Size() != 32 || !ownerRecoveryFileProtected(f, info) {
		return nil, cardvault.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil || len(b) != 32 {
		clear(b)
		return nil, cardvault.ErrInvalid
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(info, after) || after.Size() != 32 || !ownerRecoveryFileProtected(f, after) {
		clear(b)
		return nil, cardvault.ErrInvalid
	}
	return b, nil
}

func loadCardRecoveryKeyRing(active string, retained ...string) (*cardvault.KeyRing, error) {
	if len(retained) > 15 {
		return nil, cardvault.ErrInvalid
	}
	keys := make([][]byte, 0, len(retained)+1)
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	for _, path := range append([]string{active}, retained...) {
		key, err := readCardRecoveryKey(path)
		if err != nil {
			return nil, cardvault.ErrInvalid
		}
		keys = append(keys, key)
	}
	return cardvault.NewKeyRing(keys[0], keys[1:]...)
}
