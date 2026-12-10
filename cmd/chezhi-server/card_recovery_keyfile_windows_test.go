package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCardRecoveryProtectedWindowsKeyFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, bytes.Repeat([]byte{7}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	acl := func(args ...string) {
		t.Helper()
		if err := exec.Command("icacls.exe", append([]string{path}, args...)...).Run(); err != nil {
			t.Fatal("fixture ACL setup failed", err)
		}
	}
	acl("/inheritance:r", "/grant:r", "*"+user.User.Sid.String()+":(F)")
	if _, err := loadCardRecoveryKeyRing(path); err != nil {
		t.Fatal("private Windows key rejected", err)
	}
	acl("/grant", "*S-1-1-0:(R)")
	if _, err := loadCardRecoveryKeyRing(path); err == nil {
		t.Fatal("world readable key accepted")
	}
}
