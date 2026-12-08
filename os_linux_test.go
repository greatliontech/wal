//go:build linux

package wal

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func benchEvictFileCache(f *os.File) error {
	err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
	runtime.KeepAlive(f)
	return err
}

func benchSyncAndEvictFileCache(f *os.File) error {
	fd := int(f.Fd())
	err := unix.Fdatasync(fd)
	if err == nil {
		err = unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED)
	}
	runtime.KeepAlive(f)
	return err
}
