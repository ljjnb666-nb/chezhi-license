//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func openSetup(path string) (*os.File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil ||
		info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.NumberOfLinks != 1 {
		_ = syscall.CloseHandle(h)
		return nil, errors.New("unexpected Setup file identity")
	}
	return os.NewFile(uintptr(h), path), nil
}

func verifySetupPublisher(file *os.File, expected string) error {
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	const script = `$ErrorActionPreference='Stop';
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1');
$signature=Get-AuthenticodeSignature -LiteralPath $env:CHEZHI_RELEASE_SETUP;
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { exit 3 };
$hash=[Security.Cryptography.SHA256]::Create();
try { [BitConverter]::ToString($hash.ComputeHash($signature.SignerCertificate.RawData)).Replace('-','').ToLowerInvariant() } finally { $hash.Dispose() }`
	command := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", script)
	command.Env = append(os.Environ(), "CHEZHI_RELEASE_SETUP="+file.Name())
	digest, err := command.Output()
	if err != nil || strings.TrimSpace(string(digest)) != expected {
		return errors.New("Setup Authenticode publisher could not be verified")
	}
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	onDisk, err := os.Lstat(file.Name())
	if err != nil || !os.SameFile(opened, onDisk) {
		return errors.New("Setup path changed during publisher verification")
	}
	return nil
}
