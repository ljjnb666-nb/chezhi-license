//go:build linux

package main

import "golang.org/x/sys/unix"

func releaseFilesystemWritable(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(path, &fs) == nil && fs.Flags&unix.ST_RDONLY == 0 &&
		unix.Access(path, unix.W_OK|unix.X_OK) == nil
}
