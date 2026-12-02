package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestOwnerRecoveryRejectsBroadWindowsACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database-url")
	dsn := "postgres://migrator@127.0.0.1/db"
	if err := os.WriteFile(path, []byte(dsn), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	changeACL := func(args ...string) {
		t.Helper()
		if err := exec.Command("icacls.exe", append([]string{path}, args...)...).Run(); err != nil {
			t.Fatal("could not set fixture ACL", err)
		}
	}
	changeACL("/inheritance:r", "/grant:r", "*"+user.User.Sid.String()+":(F)")
	if got, err := readOwnerRecoveryURL(path); err != nil || got != dsn {
		t.Fatal("private Windows ACL rejected", err)
	}
	changeACL("/grant", "*S-1-1-0:(R)")
	if _, err := readOwnerRecoveryURL(path); err == nil {
		t.Fatal("world-readable Windows ACL accepted")
	}
}
