//go:build !windows

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func openCardRecoveryKey(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		unix.Close(fd)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(fd), "card-recovery-key"), nil
}
