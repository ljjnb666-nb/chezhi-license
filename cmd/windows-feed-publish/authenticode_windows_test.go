//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublisherRequiresValidWindowsAuthenticodeAndExactSigner(t *testing.T) {
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	result, err := exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command",
		`$ErrorActionPreference='Stop'; Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'); $s=Get-AuthenticodeSignature -LiteralPath (Join-Path $PSHOME 'powershell.exe'); if($s.Status -ne 'Valid') { exit 3 }; $h=[Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($h.ComputeHash($s.SignerCertificate.RawData)).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() }`).CombinedOutput()
	if err != nil {
		t.Fatalf("could not read Windows reference signature: %v %s", err, result)
	}
	want := strings.TrimSpace(string(result))
	original, err := os.ReadFile(shell)
	if err != nil {
		t.Fatal(err)
	}
	copy := filepath.Join(t.TempDir(), "reference.exe")
	if err := os.WriteFile(copy, original, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openSetup(copy)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := verifySetupPublisher(f, want); err != nil {
		t.Fatal(err)
	}
	if err := verifySetupPublisher(f, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted different publisher certificate")
	}
	if err := os.Rename(copy, copy+".renamed"); err == nil {
		t.Fatal("locked installer was renamed")
	}
}
