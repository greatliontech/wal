//go:build linux || darwin || freebsd

package wal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

func (ofs osFS) MkdirAll(path string) error { return os.MkdirAll(path, 0o755) }

func (ofs osFS) OpenDir(name string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return ofs.wrapCheckedDir(f, name)
}

func (ofs osFS) wrapCheckedDir(f *os.File, name string) (File, error) {
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) Create(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) OpenWrite(name string) (File, error) {
	f, err := os.OpenFile(name, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) OpenRead(name string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) Rename(oldpath, newpath string) error  { return os.Rename(oldpath, newpath) }
func (ofs osFS) Remove(name string) error              { return os.Remove(name) }
func (ofs osFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

func (ofs osFS) openDirInRoot(r *os.Root, rel, fullPath string) (File, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	return ofs.wrapCheckedDir(f, fullPath)
}

func (ofs osFS) createInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) openWriteInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.OpenFile(rel, os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

func (ofs osFS) openReadInRoot(r *os.Root, rel, _ string) (File, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	return osFile{File: f, noFullFsync: ofs.noFullFsync}, nil
}

type osFile struct {
	*os.File
	noFullFsync bool
}

func (f osFile) TryLock() error {
	fd := int(f.Fd())
	var err error
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err != unix.EINTR {
			break
		}
	}
	runtime.KeepAlive(f.File)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return fmt.Errorf("wal: %q: %w", f.Name(), ErrLocked)
	}
	return err
}
