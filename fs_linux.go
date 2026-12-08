//go:build linux

package wal

import (
	"errors"
	"runtime"

	"golang.org/x/sys/unix"
)

func (f osFile) Fallocate(size int64) error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Fallocate(fd, 0, 0, size)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f.File)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return f.Truncate(size)
	}
	return err
}

func (f osFile) Datasync() error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Fdatasync(fd)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f.File)
	return err
}

func (f osFile) Sync() error {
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
