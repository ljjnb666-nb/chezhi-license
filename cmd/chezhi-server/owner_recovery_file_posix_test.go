//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerRecoveryRejectsUnprotectedURLFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database-url")
	dsn := "postgres://migrator@127.0.0.1/db"
	if err := os.WriteFile(path, []byte(dsn+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readOwnerRecoveryURL(path); err != nil || got != dsn {
		t.Fatal("private file rejected", err)
	}
	link := path + "-symlink"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnerRecoveryURL(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnerRecoveryURL(path); err == nil {
		t.Fatal("group-readable file accepted")
	}
}
