//go:build freebsd

package wal

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func (f osFile) Fallocate(size int64) error {
	return f.Truncate(size)
}

func (f osFile) Datasync() error {
	return freebsdFsync(f)
}

func (f osFile) Sync() error {
	return freebsdFsync(f)
}

func freebsdFsync(f osFile) error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Fsync(fd)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f.File)
	return err
}
