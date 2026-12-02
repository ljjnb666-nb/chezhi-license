//go:build !windows

package main

import "os"

func ownerRecoveryFileProtected(_ *os.File, info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0
}
