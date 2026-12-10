package main

import "golang.org/x/sys/unix"

// Android can deny hard links in app-private storage. Rename without
// replacement publishes the complete draft and preserves the revision race.
func publishReleaseDraft(staged, final string) error {
	return unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, final, unix.RENAME_NOREPLACE)
}
