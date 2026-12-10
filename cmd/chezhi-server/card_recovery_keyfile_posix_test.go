//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCardRecoveryProtectedKeyFiles(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "active")
	old := filepath.Join(dir, "retained")
	for path, key := range map[string][]byte{active: bytes.Repeat([]byte{7}, 32), old: bytes.Repeat([]byte{9}, 32)} {
		if err := os.WriteFile(path, key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadCardRecoveryKeyRing(active, old); err != nil {
		t.Fatal("private key files rejected", err)
	}
	if _, err := loadCardRecoveryKeyRing(active, active); err == nil {
		t.Fatal("duplicate key accepted")
	}
	link := filepath.Join(dir, "symlink")
	if err := os.Symlink(active, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readCardRecoveryKey(link); err == nil {
		t.Fatal("symlink accepted")
	}
	hard := filepath.Join(dir, "hardlink")
	if err := os.Link(active, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := readCardRecoveryKey(active); err == nil {
		t.Fatal("multiply linked file accepted")
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(active, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readCardRecoveryKey(active); err == nil {
		t.Fatal("group readable key accepted")
	}
	if err := os.Chmod(active, 0600); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 31, 33, 4096} {
		if err := os.WriteFile(active, make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCardRecoveryKey(active); err == nil {
			t.Fatal("invalid key file length accepted", size)
		}
	}
	if err := os.WriteFile(active, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCardRecoveryKeyRing(active); err == nil {
		t.Fatal("zero key accepted")
	}
	for _, path := range []string{"relative", dir, filepath.Join(dir, "missing")} {
		if _, err := readCardRecoveryKey(path); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
}
