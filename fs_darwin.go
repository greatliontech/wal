//go:build darwin

package wal

import (
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func (f osFile) Fallocate(size int64) error {
	if size > 0 {
		fd := f.Fd()
		fst := unix.Fstore_t{
			Flags:   unix.F_ALLOCATECONTIG,
			Posmode: unix.F_PEOFPOSMODE,
			Offset:  0,
			Length:  size,
		}
		if err := unix.FcntlFstore(fd, unix.F_PREALLOCATE, &fst); err != nil {
			fst.Flags = unix.F_ALLOCATEALL
			_ = unix.FcntlFstore(fd, unix.F_PREALLOCATE, &fst)
		}
		runtime.KeepAlive(f.File)
	}
	return f.Truncate(size)
}

func (f osFile) Datasync() error {
	return darwinSync(f.File, f.noFullFsync)
}

func (f osFile) Sync() error {
	return darwinSync(f.File, f.noFullFsync)
}

func darwinFsync(f *os.File) error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Fsync(fd)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f)
	if err != nil {
		return &os.PathError{Op: "fsync", Path: f.Name(), Err: err}
	}
	return nil
}

func darwinSync(f *os.File, noFullFsync bool) error {
	if noFullFsync {
		return darwinFsync(f)
	}
	fd := f.Fd()
	var err error
	for {
		_, err = unix.FcntlInt(fd, unix.F_FULLFSYNC, 0)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f)
	if err == nil {
		return nil
	}
	if isDarwinFullFsyncUnsupported(err) {
		return darwinFsync(f)
	}
	return &os.PathError{Op: "fcntl(F_FULLFSYNC)", Path: f.Name(), Err: err}
}

func isDarwinFullFsyncUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOTTY)
}
