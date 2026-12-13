package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the existing receiver against an actual V11 archive, with the
// matching native pg_restore version in the disposable CI PostgreSQL container.
// The private age identity never goes into the export directory. No production
// keys, data, URL, or artifacts are accepted by this test helper.
func l3EncryptedReceiveFixture(t *testing.T, ctx context.Context, container string, dump []byte) []byte {
	t.Helper()
	root := t.TempDir()
	exported, receiver, bin := filepath.Join(root, "export"), filepath.Join(root, "receiver"), filepath.Join(root, "bin")
	for _, path := range []string{exported, receiver, bin} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).Output()
		if err != nil {
			t.Fatalf("fixture %s failed: %v", name, err)
		}
		return out
	}
	identity, wrong := filepath.Join(receiver, "identity"), filepath.Join(receiver, "wrong")
	run("age-keygen", "-o", identity)
	run("age-keygen", "-o", wrong)
	for _, path := range []string{identity, wrong} {
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	recipient := strings.TrimSpace(string(run("age-keygen", "-y", identity)))
	plain := filepath.Join(root, "source.dump")
	write(plain, dump, 0600)
	cipher := filepath.Join(exported, "database.dump.age")
	run("age", "-r", recipient, "-o", cipher, plain)
	encrypted, err := os.ReadFile(cipher)
	if err != nil || bytes.Equal(encrypted, dump) {
		t.Fatal("encrypted archive unavailable", err)
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	pin := digest(encrypted)
	write(filepath.Join(exported, "SHA256SUMS"), []byte(pin+"  database.dump.age\n"), 0600)
	write(filepath.Join(exported, "NOTICE"), []byte("encrypted logical database only; receiver decryption/restore not verified\n"), 0600)
	// Identical narrow adapter pattern to test-encrypted-backup.sh: only the
	// receiver's offline list/decode operations can access the test container.
	write(filepath.Join(bin, "pg_restore"), []byte(`#!/bin/bash
set -euo pipefail
case "$1" in
    --list) [ "$#" -eq 2 ]; exec docker exec -i -u postgres "$FIXTURE_PG_CONTAINER" pg_restore --list < "$2";;
    -f) [ "$#" -eq 3 ] && [ "$2" = /dev/null ]; exec docker exec -i -u postgres "$FIXTURE_PG_CONTAINER" pg_restore -f /dev/null < "$3";;
    *) exit 1;;
esac
`), 0700)
	receive := func(key, dest, expected string, success bool) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "bash", "migration/termux/encrypted-receive.sh", exported, key, dest, expected)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FIXTURE_PG_CONTAINER="+container)
		if err := cmd.Run(); (err == nil) != success {
			t.Fatal("unexpected receiver result", success, err)
		}
		if !success {
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatal("failed receive published plaintext", err)
			}
		}
	}
	receive(wrong, filepath.Join(receiver, "wrong-output"), pin, false)
	receive(identity, filepath.Join(receiver, "wrong-pin"), strings.Repeat("0", 64), false)
	damaged := append(append([]byte(nil), encrypted...), 0)
	write(cipher, damaged, 0600)
	receive(identity, filepath.Join(receiver, "tampered"), pin, false)
	// Even if the manifest and external test pin match a damaged stream,
	// authenticated age decryption itself must reject it.
	bad := digest(damaged)
	write(filepath.Join(exported, "SHA256SUMS"), []byte(bad+"  database.dump.age\n"), 0600)
	receive(identity, filepath.Join(receiver, "bad-aead"), bad, false)
	write(cipher, encrypted, 0600)
	write(filepath.Join(exported, "SHA256SUMS"), []byte(pin+"  database.dump.age\n"), 0600)
	dest := filepath.Join(receiver, "verified")
	receive(identity, dest, pin, true)
	restored, err := os.ReadFile(filepath.Join(dest, "database.dump"))
	if err != nil || !bytes.Equal(restored, dump) {
		t.Fatal("decoded archive differs", err)
	}
	// Refuse to replace a successfully published destination.
	cmd := exec.CommandContext(ctx, "bash", "migration/termux/encrypted-receive.sh", exported, identity, dest, pin)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FIXTURE_PG_CONTAINER="+container)
	if err := cmd.Run(); err == nil {
		t.Fatal("receiver overwrote verified destination")
	}
	unchanged, err := os.ReadFile(filepath.Join(dest, "database.dump"))
	if err != nil || !bytes.Equal(unchanged, dump) {
		t.Fatal("receiver changed verified destination", err)
	}
	entries, err := os.ReadDir(receiver)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".receive.") {
			t.Fatal("partial receiver output remains")
		}
	}
	t.Log("L3_REAL_AGE_V11_RECEIVE_EXACT_BYTES_AND_NEGATIVE_CASES PASS")
	return restored
}
